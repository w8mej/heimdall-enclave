//! Installed custody's relay device across console sessions (B8).
//!
//! Custody opens its authenticator once at startup, but the console-session
//! relay comes and goes: custody starts at boot before anyone logs in, the
//! intent agent restarts with the session, and a removed key ends the relay
//! session. [`ReconnectingRelay`] is the long-lived `hw.yubikey` for the
//! `relay:` transport. It connects again at the start of the next CTAPHID
//! transaction, which always begins with a broadcast `INIT`
//! ([`super::client::CtapClient::open`]), and never in the middle of one.
//!
//! * A connection that fails mid-transaction is removal of the key
//!   (`AuthenticatorYank` wipe, in [`super::relay`]) and is dropped.
//! * A connection the relay closed while idle is dropped silently: no
//!   transaction was in flight. A physical removal is observed and wiped
//!   independently by custody's USB monitor.
//! * A connection to a session that no longer holds the console is replaced
//!   at the next transaction by one to the current console session's relay.
//! * When custody is enrolled, every new connection must present the enrolled
//!   model AAGUID before the caller's `INIT` is forwarded. AAGUID names a
//!   model, not a credential: assertions are still verified against the
//!   enrolled credential and custody's own challenge.
//! * Actions that require a selected USB attachment call
//!   [`HidDevice::ensure_selected_instance`] first. The relay then binds the
//!   key's attachment from the IOKit registry, without opening it, and keeps
//!   that binding only for the current connection. Custody's USB monitor
//!   revokes it when the key is removed, as for a natively opened key.
use std::path::{Path, PathBuf};
use std::time::Duration;

use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};

use super::hid::{HidDevice, BROADCAST_CID, CMD_INIT, REPORT};
use super::relay::{RelayHidDevice, UNKNOWN_HUB_DEPTH};

type Connector = Box<dyn FnMut(&Path, Duration) -> EnclaveResult<RelayHidDevice> + Send>;

/// A held USB attachment selection: revoked by removal, released on drop.
trait Attachment: Send {
    fn is_current(&self) -> bool;
}

impl Attachment for enclave_core::power::UsbSelectionGuard {
    fn is_current(&self) -> bool {
        enclave_core::power::UsbSelectionGuard::is_current(self)
    }
}

type Binder = Box<dyn FnMut() -> EnclaveResult<Box<dyn Attachment>> + Send>;

#[cfg(all(target_os = "macos", feature = "macos-hid"))]
fn bind_registry_attachment() -> EnclaveResult<Box<dyn Attachment>> {
    Ok(Box::new(super::macos_hid::bind_sole_fido_attachment()?))
}

#[cfg(not(all(target_os = "macos", feature = "macos-hid")))]
fn bind_registry_attachment() -> EnclaveResult<Box<dyn Attachment>> {
    fail!(
        EPERM,
        "HID_TRANSPORT_NOT_COMPILED",
        "relay attachment monitoring needs a macOS build with the `macos-hid` feature"
    )
}

/// `hw.yubikey` for the `relay:` transport.
pub struct ReconnectingRelay {
    socket_dir: PathBuf,
    timeout: Duration,
    expected_aaguid: Option<[u8; 16]>,
    connect: Connector,
    bind: Binder,
    inner: Option<RelayHidDevice>,
    attachment: Option<Box<dyn Attachment>>,
    deadline_ns: Option<u64>,
}

impl std::fmt::Debug for ReconnectingRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconnectingRelay")
            .field("socket_dir", &self.socket_dir)
            .field("expected_aaguid", &self.expected_aaguid.map(hex::encode))
            .field("connected", &self.inner.is_some())
            .field("attachment_bound", &self.attachment.is_some())
            .finish()
    }
}

/// First report of a broadcast `INIT`: the only point a transaction starts.
fn starts_transaction(report: &[u8; REPORT]) -> bool {
    report[..4] == BROADCAST_CID.to_be_bytes() && report[4] == 0x80 | CMD_INIT
}

impl ReconnectingRelay {
    /// Try to connect now; when that fails, stay disconnected and connect at
    /// the first transaction. The outcome is journaled, never swallowed.
    pub fn open(socket_dir: &Path, timeout: Duration, expected_aaguid: Option<[u8; 16]>) -> Self {
        let mut relay = Self::with_connector(
            socket_dir,
            timeout,
            expected_aaguid,
            Box::new(super::relay::connect_when_free),
            Box::new(bind_registry_attachment),
        );
        if let Err(e) = relay.reconnect() {
            eprintln!(
                "{}",
                serde_json::json!({"event": "YUBIKEY_RELAY_DEFERRED", "socket_dir": socket_dir, "error": e.to_string()})
            );
        }
        relay
    }

    fn with_connector(
        socket_dir: &Path,
        timeout: Duration,
        expected_aaguid: Option<[u8; 16]>,
        connect: Connector,
        bind: Binder,
    ) -> Self {
        Self {
            socket_dir: socket_dir.to_path_buf(),
            timeout,
            expected_aaguid,
            connect,
            bind,
            inner: None,
            attachment: None,
            deadline_ns: None,
        }
    }

    /// Forget the connection and the attachment bound for it.
    fn disconnect(&mut self) {
        self.attachment = None;
        self.inner = None;
    }

    /// Drop a connection the relay closed or that belongs to an earlier
    /// console session; connect when none is held.
    fn ensure_connected(&mut self) -> EnclaveResult<()> {
        if self
            .inner
            .as_ref()
            .is_some_and(|d| !d.idle_and_open() || !d.session_current())
        {
            self.disconnect();
        }
        if self.inner.is_none() {
            self.reconnect()?;
        }
        Ok(())
    }

    fn connect_timeout(&self) -> EnclaveResult<Duration> {
        let Some(deadline) = self.deadline_ns else {
            return Ok(self.timeout);
        };
        let left = deadline.saturating_sub(enclave_core::power::continuous_time_ns());
        if left == 0 {
            fail!(ETIMEDOUT, "CTAPHID_DEADLINE_EXCEEDED");
        }
        Ok(self.timeout.min(Duration::from_nanos(left)))
    }

    fn reconnect(&mut self) -> EnclaveResult<()> {
        self.disconnect();
        let timeout = self.connect_timeout()?;
        let mut dev = (self.connect)(&self.socket_dir, timeout)?;
        dev.set_deadline_ns(self.deadline_ns)?;
        if let Some(expected) = self.expected_aaguid {
            let info = super::client::CtapClient::open(&mut dev)?.get_info()?;
            if info.aaguid != expected {
                fail!(
                    EACCES,
                    "ENROLLED_FIDO_DEVICE_NOT_FOUND",
                    "the relayed key is model {}, not the enrolled model",
                    hex::encode(info.aaguid)
                );
            }
        }
        self.inner = Some(dev);
        Ok(())
    }

    /// Whether a relay connection is currently held (diagnostics).
    pub fn is_connected(&self) -> bool {
        self.inner.is_some()
    }
}

impl HidDevice for ReconnectingRelay {
    fn write_report(&mut self, report: &[u8; REPORT]) -> EnclaveResult<()> {
        if starts_transaction(report) {
            self.ensure_connected()?;
        }
        let dev = self
            .inner
            .as_mut()
            .ok_or_else(|| err!(EIO, "YUBIKEY_RELAY_DISCONNECTED"))?;
        let result = dev.write_report(report);
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    fn read_report(&mut self) -> EnclaveResult<[u8; REPORT]> {
        let dev = self
            .inner
            .as_mut()
            .ok_or_else(|| err!(EIO, "YUBIKEY_RELAY_DISCONNECTED"))?;
        let result = dev.read_report();
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    fn ensure_selected_instance(&mut self) -> EnclaveResult<()> {
        self.ensure_connected()?;
        if !self.attachment.as_ref().is_some_and(|a| a.is_current()) {
            // Release a revoked selection before binding its replacement.
            self.attachment = None;
            self.attachment = Some((self.bind)()?);
        }
        Ok(())
    }

    fn hub_depth(&self) -> u8 {
        UNKNOWN_HUB_DEPTH
    }

    fn deadline_ns(&self) -> Option<u64> {
        self.deadline_ns
    }

    fn set_deadline_ns(&mut self, deadline: Option<u64>) -> EnclaveResult<()> {
        self.deadline_ns = deadline;
        match self.inner.as_mut() {
            Some(dev) => dev.set_deadline_ns(deadline),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::client::CtapClient;
    use super::super::relay::HELLO_MAGIC;
    use super::super::virtual_device::VirtualAuthenticator;
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    const AAGUID: [u8; 16] = [0x5a; 16];
    type Pumps = Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>;

    /// A relay session in a thread: hello, then pump reports between the
    /// socket and a virtual authenticator until the client closes.
    fn relay_session(aaguid: [u8; 16]) -> (UnixStream, std::thread::JoinHandle<()>) {
        let (client, mut relay) = UnixStream::pair().unwrap();
        let pump = std::thread::spawn(move || {
            let mut key = VirtualAuthenticator::new(aaguid);
            let mut hello = [0u8; REPORT];
            hello[..HELLO_MAGIC.len()].copy_from_slice(HELLO_MAGIC);
            if relay.write_all(&hello).is_err() {
                return;
            }
            let mut report = [0u8; REPORT];
            while relay.read_exact(&mut report).is_ok() {
                key.write_report(&report).unwrap();
                while let Ok(out) = key.read_report() {
                    if relay.write_all(&out).is_err() {
                        return;
                    }
                }
            }
        });
        (client, pump)
    }

    /// Connector serving fresh relay sessions; counts connections. `None`
    /// entries refuse, as when nobody is logged in.
    fn connector(sessions: Vec<Option<[u8; 16]>>) -> (Connector, Arc<Mutex<usize>>, Pumps) {
        let count = Arc::new(Mutex::new(0usize));
        let pumps = Arc::new(Mutex::new(Vec::new()));
        let (c, p) = (count.clone(), pumps.clone());
        let mut queue = sessions.into_iter();
        let connect: Connector = Box::new(move |_dir, timeout| {
            *c.lock().unwrap() += 1;
            match queue.next().flatten() {
                Some(aaguid) => {
                    let (client, pump) = relay_session(aaguid);
                    p.lock().unwrap().push(pump);
                    RelayHidDevice::from_authenticated(client, timeout)
                }
                None => Err(err!(EIO, "YUBIKEY_RELAY_UNAVAILABLE", "no console session")),
            }
        });
        (connect, count, pumps)
    }

    fn relay(connect: Connector, expected: Option<[u8; 16]>) -> ReconnectingRelay {
        relay_with(connect, expected, binder().0)
    }

    fn relay_with(
        connect: Connector,
        expected: Option<[u8; 16]>,
        bind: Binder,
    ) -> ReconnectingRelay {
        ReconnectingRelay::with_connector(
            Path::new("/unused"),
            Duration::from_secs(5),
            expected,
            connect,
            bind,
        )
    }

    /// Stands in for a USB selection: `revoked` is custody's monitor seeing
    /// the key removed; `live` counts selections currently held.
    struct FakeAttachment {
        revoked: Arc<std::sync::atomic::AtomicBool>,
        live: Arc<Mutex<usize>>,
    }
    impl Attachment for FakeAttachment {
        fn is_current(&self) -> bool {
            !self.revoked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl Drop for FakeAttachment {
        fn drop(&mut self) {
            *self.live.lock().unwrap() -= 1;
        }
    }

    struct Bindings {
        binds: Arc<Mutex<usize>>,
        live: Arc<Mutex<usize>>,
        revoked: Arc<Mutex<Vec<Arc<std::sync::atomic::AtomicBool>>>>,
    }

    fn binder() -> (Binder, Bindings) {
        let b = Bindings {
            binds: Arc::new(Mutex::new(0)),
            live: Arc::new(Mutex::new(0)),
            revoked: Arc::new(Mutex::new(Vec::new())),
        };
        let (binds, live, revoked) = (b.binds.clone(), b.live.clone(), b.revoked.clone());
        let bind: Binder = Box::new(move || {
            // One selection at a time, as enclave_core::power enforces.
            if *live.lock().unwrap() != 0 {
                return Err(err!(EAGAIN, "USB_SELECTION_ALREADY_BOUND"));
            }
            *binds.lock().unwrap() += 1;
            *live.lock().unwrap() += 1;
            let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            revoked.lock().unwrap().push(flag.clone());
            Ok(Box::new(FakeAttachment {
                revoked: flag,
                live: live.clone(),
            }) as Box<dyn Attachment>)
        });
        (bind, b)
    }

    #[test]
    fn a_governed_action_connects_and_binds_before_any_transaction() {
        let (connect, count, _pumps) = connector(vec![None, Some(AAGUID)]);
        let (bind, b) = binder();
        let mut dev = relay_with(connect, Some(AAGUID), bind);
        assert!(dev.reconnect().is_err(), "custody started before login");
        dev.ensure_selected_instance().unwrap();
        assert!(dev.is_connected());
        assert_eq!((*b.binds.lock().unwrap(), *b.live.lock().unwrap()), (1, 1));
        // The following transaction keeps that connection and selection.
        assert_eq!(get_info(&mut dev).unwrap(), AAGUID);
        dev.ensure_selected_instance().unwrap();
        assert_eq!(*count.lock().unwrap(), 2);
        assert_eq!(*b.binds.lock().unwrap(), 1);
    }

    #[test]
    fn a_removed_key_is_bound_again_only_after_its_selection_is_released() {
        let (connect, _count, _pumps) = connector(vec![Some(AAGUID)]);
        let (bind, b) = binder();
        let mut dev = relay_with(connect, None, bind);
        dev.ensure_selected_instance().unwrap();
        b.revoked.lock().unwrap()[0].store(true, std::sync::atomic::Ordering::SeqCst);
        // The fake binder refuses while the revoked selection is still held.
        dev.ensure_selected_instance().unwrap();
        assert_eq!((*b.binds.lock().unwrap(), *b.live.lock().unwrap()), (2, 1));
    }

    #[test]
    fn losing_the_connection_releases_its_selection() {
        let (connect, _count, _pumps) = connector(vec![Some(AAGUID), Some(AAGUID)]);
        let (bind, b) = binder();
        let mut dev = relay_with(connect, None, bind);
        dev.ensure_selected_instance().unwrap();
        dev.inner.as_ref().unwrap().shutdown_for_test();
        assert!(dev.read_report().is_err());
        assert!(!dev.is_connected());
        assert_eq!(
            *b.live.lock().unwrap(),
            0,
            "no selection outlives its connection"
        );
        dev.ensure_selected_instance().unwrap();
        assert_eq!((*b.binds.lock().unwrap(), *b.live.lock().unwrap()), (2, 1));
    }

    #[test]
    fn a_failed_bind_keeps_no_selection_and_reports_why() {
        let (connect, _count, _pumps) = connector(vec![Some(AAGUID)]);
        let bind: Binder = Box::new(|| Err(err!(EACCES, "FIDO_MULTIPLE_MATCHING_DEVICES")));
        let mut dev = relay_with(connect, None, bind);
        let e = dev.ensure_selected_instance().unwrap_err();
        assert!(e.is("FIDO_MULTIPLE_MATCHING_DEVICES"), "{e:?}");
        assert!(dev.attachment.is_none());
    }

    fn get_info(dev: &mut ReconnectingRelay) -> EnclaveResult<[u8; 16]> {
        Ok(CtapClient::open(dev)?.get_info()?.aaguid)
    }

    #[test]
    fn a_relay_absent_at_boot_is_reached_at_the_first_transaction() {
        let (connect, count, _pumps) = connector(vec![None, Some(AAGUID)]);
        let mut dev = relay(connect, None);
        assert!(dev.reconnect().is_err(), "nobody logged in yet");
        assert!(!dev.is_connected());
        assert_eq!(get_info(&mut dev).unwrap(), AAGUID);
        assert_eq!(*count.lock().unwrap(), 2);
    }

    #[test]
    fn transactions_reuse_one_connection_while_it_stays_open() {
        let (connect, count, _pumps) = connector(vec![Some(AAGUID)]);
        let mut dev = relay(connect, None);
        for _ in 0..3 {
            assert_eq!(get_info(&mut dev).unwrap(), AAGUID);
        }
        assert_eq!(*count.lock().unwrap(), 1);
    }

    #[test]
    fn a_relay_restarted_while_idle_is_reconnected_at_the_next_transaction() {
        let (first, first_pump) = relay_session(AAGUID);
        let mut held = Some(first);
        let count = Arc::new(Mutex::new(0usize));
        let c = count.clone();
        let connect: Connector = Box::new(move |_dir, timeout| {
            *c.lock().unwrap() += 1;
            let stream = match held.take() {
                Some(stream) => stream,
                None => relay_session(AAGUID).0,
            };
            RelayHidDevice::from_authenticated(stream, timeout)
        });
        let mut dev = relay(connect, None);
        assert_eq!(get_info(&mut dev).unwrap(), AAGUID);
        // The intent agent restarts: its end of the first session closes.
        dev.inner.as_ref().unwrap().shutdown_for_test();
        first_pump.join().unwrap();
        assert_eq!(get_info(&mut dev).unwrap(), AAGUID);
        assert_eq!(*count.lock().unwrap(), 2);
    }

    #[test]
    fn a_reconnected_key_must_be_the_enrolled_model() {
        let other = [0x11; 16];
        let (connect, _count, _pumps) = connector(vec![Some(other), Some(AAGUID)]);
        let mut dev = relay(connect, Some(AAGUID));
        let e = get_info(&mut dev).unwrap_err();
        assert!(e.is("ENROLLED_FIDO_DEVICE_NOT_FOUND"), "{e:?}");
        assert!(!dev.is_connected(), "a wrong model is never kept");
        assert_eq!(get_info(&mut dev).unwrap(), AAGUID);
    }

    #[test]
    fn no_report_is_sent_mid_transaction_without_a_connection() {
        let (connect, count, _pumps) = connector(vec![Some(AAGUID)]);
        let mut dev = relay(connect, None);
        let mut continuation = [0u8; REPORT];
        continuation[..4].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        continuation[4] = 0x80 | 0x10; // CBOR on an allocated channel
        let e = dev.write_report(&continuation).unwrap_err();
        assert!(e.is("YUBIKEY_RELAY_DISCONNECTED"), "{e:?}");
        assert!(dev
            .read_report()
            .unwrap_err()
            .is("YUBIKEY_RELAY_DISCONNECTED"));
        assert_eq!(*count.lock().unwrap(), 0, "only an INIT may connect");
    }

    #[test]
    fn relayed_keys_report_unknown_topology_even_when_disconnected() {
        let (connect, _count, _pumps) = connector(vec![]);
        let dev = relay(connect, None);
        assert_eq!(dev.hub_depth(), UNKNOWN_HUB_DEPTH);
    }
}
