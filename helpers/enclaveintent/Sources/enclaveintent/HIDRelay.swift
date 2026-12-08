import Darwin
import Foundation
import IOKit
import IOKit.hid

/// Console-session CTAPHID relay for installed custody (B8).
///
/// macOS refuses IOKit HID to the custody service account (`_piivault`,
/// UID 703): `IOHIDManagerOpen` returns `kIOReturnNotPrivileged`. The console
/// user may open and seize the key, so this helper relays raw 64-byte
/// CTAPHID reports between the key and custody over
/// `/var/run/enclave/intent/<uid>/ctaphid.sock`, the root-created per-session
/// directory that already holds `intent.sock`.
///
/// The relay authenticates custody exactly as the intent server does (UID and
/// pinned code identity) and serves one client at a time. It opens and seizes
/// the key only for a connected client, and closes both on either side's end.
/// It cannot mint assertions: credential keys stay in the authenticator and
/// custody verifies attestation and every assertion itself
/// (`crates/enclave-custody-vaultd/src/ctap/relay.rs`).
final class HIDRelay {
    static let socketName = "ctaphid.sock"
    static let helloMagic = Array("depot CTAPHID relay v1".utf8)
    static let reportSize = 64
    private static let fidoUsagePage = 0xF1D0
    private static let fidoUsage = 0x01

    private let path: String
    private let nativeTestMode: Bool
    private var serverFd: Int32 = -1
    private var listenSource: DispatchSourceRead?
    private var busy = false // main queue only
    /// One client that arrived while a session was still ending (the startup
    /// probe disconnects and custody reconnects at once). Main queue only.
    private var pendingFd: Int32 = -1

    init(path: String, nativeTestMode: Bool) {
        self.path = path
        self.nativeTestMode = nativeTestMode
    }

    /// Bind the relay socket. A failure leaves the intent server running.
    func start() -> Bool {
        #if !depot_NATIVE_TESTING
        guard PeerIdentity.socketDirectoryIsProtected(path, socketName: HIDRelay.socketName) else {
            fputs("enclave-intent: hid relay needs the protected console-session directory\n", stderr)
            return false
        }
        #endif
        guard let fd = HIDRelay.listen(at: path) else { return false }
        serverFd = fd
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setEventHandler { [weak self] in self?.accept() }
        source.resume()
        listenSource = source
        return true
    }

    private static func listen(at path: String) -> Int32? {
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { perror("hid relay socket"); return nil }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: UInt8.self)
            for (i, b) in bytes.enumerated() { raw[i] = b }
            raw[bytes.count] = 0
        }
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0, chmod(path, 0o660) == 0, Darwin.listen(fd, 2) == 0 else {
            perror("hid relay bind")
            close(fd)
            return nil
        }
        return fd
    }

    private func accept() {
        let clientFd = Darwin.accept(serverFd, nil, nil)
        guard clientFd >= 0 else { return }
        guard !busy else {
            // One session at a time, like a seized device. A single client
            // waits for the current session to end; any further one sees EOF.
            if pendingFd < 0 { pendingFd = clientFd } else { close(clientFd) }
            return
        }
        serve(clientFd)
    }

    private func serve(_ clientFd: Int32) {
        guard authenticated(clientFd) else {
            fputs("enclave-intent: hid relay rejected an unverified peer\n", stderr)
            close(clientFd)
            return
        }
        busy = true
        let thread = Thread { [weak self] in
            RelaySession(fd: clientFd).run()
            DispatchQueue.main.async { self?.sessionEnded() }
        }
        thread.name = "enclave-intent.hid-relay"
        thread.start()
    }

    private func sessionEnded() {
        busy = false
        guard pendingFd >= 0 else { return }
        let next = pendingFd
        pendingFd = -1
        serve(next)
    }

    private func authenticated(_ fd: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0 else { return false }
        #if depot_NATIVE_TESTING
        if nativeTestMode && uid == geteuid() { return true }
        #endif
        guard uid == PeerIdentity.custodyUid else { return false }
        #if depot_NATIVE_TESTING
        return true
        #else
        return PeerIdentity.verifyCustody(fd)
        #endif
    }

    /// Open the single FIDO HID interface, seized. Nil when absent, ambiguous
    /// or refused; the caller then closes the client before any hello. The
    /// manager must outlive the session: releasing it closes the device.
    fileprivate static func openKey() -> (IOHIDManager, IOHIDDevice)? {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let matching: [String: Any] = [
            kIOHIDDeviceUsagePageKey as String: fidoUsagePage,
            kIOHIDDeviceUsageKey as String: fidoUsage,
        ]
        IOHIDManagerSetDeviceMatching(manager, matching as CFDictionary)
        guard IOHIDManagerOpen(manager, IOOptionBits(kIOHIDOptionsTypeNone)) == kIOReturnSuccess,
              let set = IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice>,
              set.count == 1, let device = set.first,
              IOHIDDeviceOpen(device, IOOptionBits(kIOHIDOptionsTypeSeizeDevice)) == kIOReturnSuccess
        else {
            fputs("enclave-intent: hid relay found no single FIDO key it could seize\n", stderr)
            return nil
        }
        return (manager, device)
    }
}

/// One custody connection: the key is open and seized only for its lifetime.
private final class RelaySession {
    let fd: Int32
    private var manager: IOHIDManager?
    private var device: IOHIDDevice?
    private var runLoop: CFRunLoop?
    private let input = UnsafeMutablePointer<UInt8>.allocate(capacity: HIDRelay.reportSize)
    private let lock = NSLock()
    private var ended = false
    private let readerDone = DispatchSemaphore(value: 0)

    init(fd: Int32) { self.fd = fd }

    deinit { input.deallocate() }

    func run() {
        defer { close(fd) }
        guard let (manager, device) = HIDRelay.openKey() else { return }
        self.manager = manager
        self.device = device
        runLoop = CFRunLoopGetCurrent()
        let context = Unmanaged.passUnretained(self).toOpaque()
        IOHIDDeviceRegisterInputReportCallback(device, input, HIDRelay.reportSize, { context, result, _, _, _, report, length in
            guard let context else { return }
            let session = Unmanaged<RelaySession>.fromOpaque(context).takeUnretainedValue()
            guard result == kIOReturnSuccess, length == HIDRelay.reportSize else {
                fputs("enclave-intent: hid relay input report result=\(String(format: "%#x", result)) length=\(length)\n", stderr)
                session.end(); return
            }
            guard session.send(report, count: length) else { session.end(); return }
        }, context)
        IOHIDDeviceRegisterRemovalCallback(device, { context, _, _ in
            guard let context else { return }
            fputs("enclave-intent: hid relay key removed\n", stderr)
            Unmanaged<RelaySession>.fromOpaque(context).takeUnretainedValue().end()
        }, context)
        IOHIDDeviceScheduleWithRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)

        var hello = [UInt8](repeating: 0, count: HIDRelay.reportSize)
        hello.replaceSubrange(0..<HIDRelay.helloMagic.count, with: HIDRelay.helloMagic)
        var readerStarted = false
        if hello.withUnsafeBufferPointer({ send($0.baseAddress!, count: $0.count) }) {
            let reader = Thread { [self] in forwardToKey(); readerDone.signal() }
            reader.start()
            readerStarted = true
            while !isEnded() {
                CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.25, false)
            }
        }
        end()
        // The reader must leave read(2) before run() closes the descriptor.
        if readerStarted { readerDone.wait() }
        IOHIDDeviceUnscheduleFromRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
        IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone))
        IOHIDManagerClose(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        self.device = nil
        self.manager = nil
    }

    /// Custody → key: whole 64-byte output reports, report ID 0.
    private func forwardToKey() {
        var report = [UInt8](repeating: 0, count: HIDRelay.reportSize)
        while !isEnded() {
            guard readExact(&report), let device else { break }
            let result = report.withUnsafeBufferPointer {
                IOHIDDeviceSetReport(device, kIOHIDReportTypeOutput, 0, $0.baseAddress!, $0.count)
            }
            if result != kIOReturnSuccess {
                fputs("enclave-intent: hid relay output report failed \(String(format: "%#x", result))\n", stderr)
                break
            }
        }
        end()
    }

    /// Key → custody.
    fileprivate func send(_ bytes: UnsafePointer<UInt8>, count: Int) -> Bool {
        var written = 0
        while written < count {
            let n = write(fd, bytes.advanced(by: written), count - written)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            written += n
        }
        return true
    }

    private func readExact(_ buffer: inout [UInt8]) -> Bool {
        var got = 0
        while got < buffer.count {
            let want = buffer.count - got
            let n = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress!.advanced(by: got), want) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            got += n
        }
        return true
    }

    fileprivate func end() {
        lock.lock()
        let first = !ended
        ended = true
        lock.unlock()
        // Unblock the reader thread's read(2); close happens once, in run().
        if first { shutdown(fd, SHUT_RDWR) }
        if let runLoop { CFRunLoopWakeUp(runLoop) }
    }

    private func isEnded() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return ended
    }
}
