//! Console-session HID relay transport (B8, `--yubikey-transport relay:<socket-dir>`).
//!
//! macOS refuses IOKit HID access to non-console service accounts: as
//! `_piivault` (UID 703), `IOHIDManagerOpen` on the FIDO usage page returns
//! `kIOReturnNotPrivileged` with or without Seatbelt. The console user's
//! `enclave-intent` helper can open and seize the key, so it relays raw
//! 64-byte CTAPHID reports over a socket in the root-created per-session
//! directory `<socket-dir>/intent/<console uid>/ctaphid.sock`.
//!
//! What the relay can and cannot do:
//!
//! * Custody authenticates it exactly as it authenticates the intent helper:
//!   the server must be the current console UID and, when code signing is
//!   enforced, the pinned `enclave-intent` identity.
//! * It sees only CTAPHID frames. Credential keys and attestation stay in the
//!   authenticator. Custody still verifies attestation against MDS at
//!   enrollment and every assertion against the enrolled credential and its
//!   own fresh challenge, so a relay cannot mint an assertion.
//! * It can delay, drop or close. A closed relay is treated as removal of the
//!   key (`AuthenticatorYank`), as for the emulator socket.
//! * It reports no USB topology. [`UNKNOWN_HUB_DEPTH`] fails every `L3`
//!   direct-attachment check, so `L3` custody never runs over a relay.
//!
//! Wire protocol: the relay sends one 64-byte hello report
//! (`HELLO_MAGIC ‖ 0…`), then both directions carry only CTAPHID reports.
//! The magic differs from the emulator's, so neither client accepts the other.
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};

use super::hid::{HidDevice, REPORT};

/// Hello magic of the console-session relay.
pub const HELLO_MAGIC: &[u8; 23] = b"depot CTAPHID relay v1";
/// Socket file name inside the per-session intent directory.
pub const RELAY_SOCKET: &str = "ctaphid.sock";
/// Topology depth reported for a relayed key: unknown, so never `L3`-direct.
pub const UNKNOWN_HUB_DEPTH: u8 = u8::MAX;

/// `<socket_dir>/intent/<uid>/ctaphid.sock`.
pub fn socket_path(socket_dir: &Path, uid: u32) -> PathBuf {
    socket_dir
        .join("intent")
        .join(uid.to_string())
        .join(RELAY_SOCKET)
}

/// UID 703's side: a [`HidDevice`] over the authenticated relay socket.
#[derive(Debug)]
pub struct RelayHidDevice {
    s: UnixStream,
    deadline_ns: Option<u64>,
    io_timeout: Duration,
    /// Console UID whose session serves this connection (`None` in tests).
    console: Option<u32>,
}

impl RelayHidDevice {
    /// Connect to the current console session's relay, authenticate it and
    /// read its hello.
    pub fn connect(socket_dir: &Path, timeout: Duration) -> EnclaveResult<Self> {
        use enclave_core::codesign::{self, CodeRequirement};
        let uid = console_uid()?;
        let requirement = if codesign::enforced() {
            Some(CodeRequirement::pinned_boundary(
                codesign::INTENT_IDENTIFIER,
            )?)
        } else {
            None
        };
        let client = enclave_core::ipc::Client::connect_verified_deadline(
            &socket_path(socket_dir, uid),
            uid,
            requirement.as_ref(),
            timeout,
        )
        .map_err(|e| {
            if relay_hung_up_before_credentials(&e) {
                err!(
                    EAGAIN,
                    "HID_SEIZED",
                    "the relay closed before its credentials could be read: {e}"
                )
            } else {
                err!(EIO, "YUBIKEY_RELAY_UNAVAILABLE", "{e}")
            }
        })?;
        if console_uid()? != uid {
            fail!(EACCES, "CONSOLE_SESSION_CHANGED");
        }
        let mut dev = Self::from_authenticated(client.into_authenticated_stream(), timeout)?;
        dev.console = Some(uid);
        Ok(dev)
    }

    /// Read and check the hello on an already authenticated stream.
    pub(crate) fn from_authenticated(mut s: UnixStream, timeout: Duration) -> EnclaveResult<Self> {
        // Darwin rejects SO_RCVTIMEO (EINVAL) once the peer has closed.
        s.set_read_timeout(Some(timeout))
            .map_err(|e| match e.raw_os_error() {
                Some(libc::EINVAL) => {
                    err!(EAGAIN, "HID_SEIZED", "the relay closed before its hello")
                }
                _ => err!(EIO, "HID_IO", "{e}"),
            })?;
        let mut hello = [0u8; REPORT];
        s.read_exact(&mut hello).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => {
                err!(
                    EAGAIN,
                    "HID_SEIZED",
                    "the relay serves another client or has no key"
                )
            }
            _ => err!(EIO, "HID_IO", "{e}"),
        })?;
        if &hello[..HELLO_MAGIC.len()] != HELLO_MAGIC {
            fail!(EINVAL, "YUBIKEY_RELAY_HELLO_INVALID");
        }
        Ok(Self {
            s,
            deadline_ns: None,
            io_timeout: timeout,
            console: None,
        })
    }

    /// False once another user holds the console (fast user switching keeps
    /// the previous session's relay running in the background).
    pub(crate) fn session_current(&self) -> bool {
        self.console
            .is_none_or(|uid| console_uid().ok() == Some(uid))
    }

    /// Between transactions the relay sends nothing. True when the stream is
    /// still open and empty; false when the relay closed it (EOF) or left
    /// unsolicited bytes, either of which ends this connection.
    pub(crate) fn idle_and_open(&self) -> bool {
        use std::os::fd::AsRawFd;
        let mut byte = 0u8;
        // SAFETY: valid fd and a one-byte buffer; MSG_PEEK consumes nothing.
        let n = unsafe {
            libc::recv(
                self.s.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        n < 0
            && matches!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EAGAIN)
            )
    }

    /// Test hook: end this connection as a restarting relay would.
    #[cfg(test)]
    pub(crate) fn shutdown_for_test(&self) {
        let _ = self.s.shutdown(std::net::Shutdown::Both);
    }

    fn remaining_timeout(&self) -> EnclaveResult<Duration> {
        super::hid::check_deadline(self)?;
        Ok(self.deadline_ns.map_or(self.io_timeout, |deadline| {
            self.io_timeout.min(Duration::from_nanos(
                deadline
                    .saturating_sub(enclave_core::power::continuous_time_ns())
                    .max(1),
            ))
        }))
    }
}

/// How long a busy relay (`HID_SEIZED`) is retried. The relay ends a session
/// asynchronously, so a connection right after the previous one closed (the
/// startup probe, then the daemon's own open) can find it still busy.
pub const BUSY_RETRY_WINDOW: Duration = Duration::from_secs(5);
const BUSY_RETRY_STEP: Duration = Duration::from_millis(100);

/// [`RelayHidDevice::connect`], retrying `HID_SEIZED` for [`BUSY_RETRY_WINDOW`].
pub fn connect_when_free(socket_dir: &Path, timeout: Duration) -> EnclaveResult<RelayHidDevice> {
    retry_while_seized(BUSY_RETRY_WINDOW, BUSY_RETRY_STEP, || {
        RelayHidDevice::connect(socket_dir, timeout)
    })
}

fn retry_while_seized<T>(
    window: Duration,
    step: Duration,
    mut attempt: impl FnMut() -> EnclaveResult<T>,
) -> EnclaveResult<T> {
    let start = std::time::Instant::now();
    loop {
        match attempt() {
            Err(e) if e.is("HID_SEIZED") && start.elapsed() + step <= window => {
                std::thread::sleep(step)
            }
            other => return other,
        }
    }
}

/// A busy relay accepts and closes at once; reading the closed peer's
/// credentials then fails. Retrying is safe: every attempt re-authenticates.
fn relay_hung_up_before_credentials(e: &enclave_core::EnclaveError) -> bool {
    e.is("LOCAL_PEERTOKEN_UNAVAILABLE") || e.is("GETPEEREID_FAILED")
}

fn console_uid() -> EnclaveResult<u32> {
    #[cfg(target_os = "macos")]
    return enclave_core::runtime_paths::console_uid()
        .ok_or_else(|| err!(EACCES, "NO_CONSOLE_USER"));
    #[cfg(not(target_os = "macos"))]
    return Ok(enclave_core::ipc::geteuid());
}

/// A relay that closes or fails mid-exchange is removal of the key.
fn removed() -> enclave_core::EnclaveError {
    enclave_core::power::registry().execute(enclave_core::power::WipeTrigger::AuthenticatorYank);
    err!(EIO, "DEVICE_REMOVED")
}

fn timed_out(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

impl HidDevice for RelayHidDevice {
    fn write_report(&mut self, report: &[u8; REPORT]) -> EnclaveResult<()> {
        let mut sent = 0;
        while sent < REPORT {
            self.s
                .set_write_timeout(Some(self.remaining_timeout()?))
                .map_err(|_| err!(EIO, "HID_IO"))?;
            match self.s.write(&report[sent..]) {
                Ok(0) => return Err(removed()),
                Ok(count) => sent += count,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if timed_out(e.kind()) => return Err(err!(ETIMEDOUT, "HID_WRITE_TIMEOUT")),
                Err(_) => return Err(removed()),
            }
        }
        super::hid::check_deadline(self)
    }

    fn read_report(&mut self) -> EnclaveResult<[u8; REPORT]> {
        let mut report = [0u8; REPORT];
        let mut received = 0;
        while received < REPORT {
            self.s
                .set_read_timeout(Some(self.remaining_timeout()?))
                .map_err(|_| err!(EIO, "HID_IO"))?;
            match self.s.read(&mut report[received..]) {
                Ok(0) => return Err(removed()),
                Ok(count) => received += count,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if timed_out(e.kind()) => return Err(err!(ETIMEDOUT, "HID_READ_TIMEOUT")),
                Err(_) => return Err(removed()),
            }
        }
        super::hid::check_deadline(self)?;
        Ok(report)
    }

    fn hub_depth(&self) -> u8 {
        UNKNOWN_HUB_DEPTH
    }

    fn deadline_ns(&self) -> Option<u64> {
        self.deadline_ns
    }

    fn set_deadline_ns(&mut self, deadline: Option<u64>) -> EnclaveResult<()> {
        self.deadline_ns = deadline;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().unwrap()
    }

    fn hello() -> [u8; REPORT] {
        let mut h = [0u8; REPORT];
        h[..HELLO_MAGIC.len()].copy_from_slice(HELLO_MAGIC);
        h
    }

    #[test]
    fn socket_lives_in_the_root_created_console_session_directory() {
        assert_eq!(
            socket_path(Path::new("/var/run/enclave"), 501),
            Path::new("/var/run/enclave/intent/501/ctaphid.sock")
        );
    }

    #[test]
    fn reports_round_trip_after_a_relay_hello() {
        let (client, mut relay) = pair();
        relay.write_all(&hello()).unwrap();
        let mut dev = RelayHidDevice::from_authenticated(client, Duration::from_secs(2)).unwrap();
        let mut out = [0u8; REPORT];
        out[0] = 0xff;
        out[4] = 0x86;
        dev.write_report(&out).unwrap();
        let mut seen = [0u8; REPORT];
        relay.read_exact(&mut seen).unwrap();
        assert_eq!(seen, out);
        let mut back = [0u8; REPORT];
        back[0] = 0x11;
        relay.write_all(&back).unwrap();
        assert_eq!(dev.read_report().unwrap(), back);
    }

    #[test]
    fn emulator_hello_and_garbage_are_refused() {
        let (client, mut relay) = pair();
        let mut emulator = [0u8; REPORT];
        emulator[..26].copy_from_slice(b"depot CTAPHID emulator v1");
        relay.write_all(&emulator).unwrap();
        let e = RelayHidDevice::from_authenticated(client, Duration::from_secs(2)).unwrap_err();
        assert!(e.is("YUBIKEY_RELAY_HELLO_INVALID"));
    }

    #[test]
    fn a_relay_that_closes_before_hello_reads_as_seized() {
        let (client, relay) = pair();
        drop(relay);
        let e = RelayHidDevice::from_authenticated(client, Duration::from_secs(2)).unwrap_err();
        assert!(e.is("HID_SEIZED"), "{e:?}");
    }

    /// Hardware: a native-test `enclave-intent` relay with a YubiKey attached.
    /// `depot_RELAY_SOCKET=<dir>/ctaphid.sock cargo test -p enclave-custody-vaultd
    /// --lib ctap::relay::tests::get_info_through_a_live_relay -- --ignored`
    #[test]
    #[ignore = "needs a live relay and a physical key"]
    fn get_info_through_a_live_relay() {
        let path = std::env::var("depot_RELAY_SOCKET").expect("depot_RELAY_SOCKET");
        let stream = UnixStream::connect(path).unwrap();
        let mut dev = RelayHidDevice::from_authenticated(stream, Duration::from_secs(10)).unwrap();
        let info = super::super::client::CtapClient::open(&mut dev)
            .unwrap()
            .get_info()
            .unwrap();
        eprintln!(
            "relayed getInfo: aaguid={} firmware={:?}",
            hex::encode(info.aaguid),
            info.firmware_version
        );
        assert_ne!(info.aaguid, [0u8; 16]);
    }

    #[test]
    fn a_relay_still_ending_its_last_session_is_retried_briefly() {
        let mut calls = 0;
        let got = retry_while_seized(Duration::from_secs(1), Duration::from_millis(1), || {
            calls += 1;
            if calls < 3 {
                Err(err!(EAGAIN, "HID_SEIZED"))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(got.unwrap(), 3);
    }

    #[test]
    fn only_a_peer_gone_before_credentials_counts_as_busy() {
        assert!(relay_hung_up_before_credentials(&err!(
            EACCES,
            "LOCAL_PEERTOKEN_UNAVAILABLE"
        )));
        assert!(relay_hung_up_before_credentials(&err!(
            EACCES,
            "GETPEEREID_FAILED"
        )));
        assert!(!relay_hung_up_before_credentials(&err!(
            EACCES,
            "PEER_UID_MISMATCH"
        )));
        assert!(!relay_hung_up_before_credentials(&err!(
            EACCES,
            "CODE_SIGNATURE_INVALID"
        )));
    }

    #[test]
    fn a_relay_that_stays_busy_or_fails_otherwise_is_not_retried_forever() {
        let start = std::time::Instant::now();
        let busy: EnclaveResult<()> =
            retry_while_seized(Duration::from_millis(50), Duration::from_millis(10), || {
                Err(err!(EAGAIN, "HID_SEIZED"))
            });
        assert!(busy.unwrap_err().is("HID_SEIZED"));
        assert!(start.elapsed() < Duration::from_secs(1));
        let mut calls = 0;
        let other: EnclaveResult<()> =
            retry_while_seized(Duration::from_secs(1), Duration::from_millis(1), || {
                calls += 1;
                Err(err!(EIO, "YUBIKEY_RELAY_UNAVAILABLE"))
            });
        assert!(other.unwrap_err().is("YUBIKEY_RELAY_UNAVAILABLE"));
        assert_eq!(calls, 1, "only a busy relay is retried");
    }

    #[test]
    fn relayed_keys_never_pass_an_l3_direct_attachment_check() {
        let (client, mut relay) = pair();
        relay.write_all(&hello()).unwrap();
        let dev = RelayHidDevice::from_authenticated(client, Duration::from_secs(2)).unwrap();
        assert_ne!(dev.hub_depth(), 1, "L3 requires hub_depth == 1");
        assert!(dev.hub_depth() > 1, "L3 ceremonies refuse hub_depth > 1");
    }
}
