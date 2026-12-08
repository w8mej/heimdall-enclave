//! The screen-lock wipe socket (B8, owner decision 2026-12-02).
//!
//! The console user's intent helper reports a screen lock to the supervisor,
//! which fans the wipe out to every daemon. The primary supervisor socket is
//! `root:_enclave_sup_c 2750`, open to UID 702 only (FS-702 §11.3), so the
//! helper could never reach it. This second socket serves the lock alone:
//! its directory is `root:wheel 0755`, so only root can create or replace
//! the socket, and the socket is `0666`, like the client gateway's. The
//! kernel peer UID (the console user) and the intent helper's code identity
//! are checked before any frame is read.
//!
//! The console user is read per connection and again per request (YKD-14:
//! no stale console reuse). After a logout or fast user switch only the new
//! console user's helper is admitted, and at the login window nobody is.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::{SupervisorRequest, SupervisorResponse, WipeChannels};
use crate::error::EnclaveResult;
use crate::ipc::{self, PeerCredentials, PeerPolicy, SocketAccess};
use crate::power::WipeTrigger;
use crate::{err, fail};

/// Socket sub-directory (`<socket_dir>/session-lock/session-lock.sock`).
pub const LOCK_SOCKET_DIR: &str = "session-lock";

/// The screen-lock socket under a mesh directory.
pub fn lock_socket_path(socket_dir: &Path) -> PathBuf {
    socket_dir.join(LOCK_SOCKET_DIR).join("session-lock.sock")
}

/// The console user's intent helper; the development fleet's single UID.
fn lock_peer_policy(dev: bool, me: u32, console_user: u32) -> PeerPolicy {
    if dev {
        PeerPolicy::allow([me])
    } else {
        PeerPolicy::allow([]).require(console_user, crate::codesign::CodeRequirement::intent())
    }
}

/// The current console user, read when asked (`None` at the login window).
pub type Console = dyn Fn() -> Option<u32> + Send + Sync;

/// Admit a connection from the current console user's intent helper.
fn authenticate(dev: bool, me: u32, console: &Console, peer: &PeerCredentials) -> EnclaveResult<PeerCredentials> {
    if dev {
        return lock_peer_policy(dev, me, me).check(peer);
    }
    match console() {
        Some(user) => lock_peer_policy(dev, me, user).check(peer),
        None => fail!(EACCES, "NO_CONSOLE_USER"),
    }
}

/// `SessionLocked` only; anything else belongs on the primary socket. The
/// console is checked again: the session may have switched since connect.
fn lock_handler(dev: bool, console: Arc<Console>, wipes: Arc<WipeChannels>)
    -> impl Fn(&PeerCredentials, SupervisorRequest) -> EnclaveResult<SupervisorResponse> + Send + Sync + 'static {
    move |peer, request| match request {
        SupervisorRequest::SessionLocked => {
            if !dev && console() != Some(peer.uid) {
                fail!(EACCES, "SESSION_LOCK_CONSOLE_CHANGED");
            }
            Ok(SupervisorResponse::WipeCompleted(wipes.fanout(WipeTrigger::SessionLocked).receipts))
        }
        _ => fail!(EPERM, "SESSION_LOCK_SOCKET_ONLY"),
    }
}

/// Whether the console left a user: a logout, a switch to the login window
/// or a direct switch to another user. The leaving user's session (and
/// any authority their Touch ID granted) must not serve whoever is next.
pub fn console_left(previous: Option<u32>, now: Option<u32>) -> bool {
    previous.is_some() && now != previous
}

/// Follows the console owner between polls and wipes when it leaves a user.
#[derive(Debug)]
pub struct ConsoleWatch {
    last: Option<u32>,
}

impl ConsoleWatch {
    /// Start from the current console owner.
    pub fn new(now: Option<u32>) -> Self {
        Self { last: now }
    }

    /// Record the console owner; fan out a wipe if it left a user. Returns
    /// the fan-out's completeness when one ran.
    pub fn observe(&mut self, now: Option<u32>, wipes: &WipeChannels) -> Option<bool> {
        let previous = std::mem::replace(&mut self.last, now);
        if !console_left(previous, now) {
            return None;
        }
        let fmt = |u: Option<u32>| u.map_or_else(|| "none".to_string(), |u| u.to_string());
        eprintln!("SESSION_CONSOLE_CHANGED from={} to={}", fmt(previous), fmt(now));
        let complete = wipes.fanout(WipeTrigger::SessionLocked).complete();
        if !complete {
            eprintln!("SESSION_CONSOLE_WIPE_INCOMPLETE from={}", fmt(previous));
        }
        Some(complete)
    }
}

/// Bind the lock socket and serve it on its own thread until `stop`.
pub fn start(socket_dir: &Path, dev: bool, wipes: Arc<WipeChannels>, stop: Arc<AtomicBool>) -> EnclaveResult<()> {
    start_with_console(socket_dir, dev, Arc::new(crate::runtime_paths::console_uid), wipes, stop)
}

fn start_with_console(socket_dir: &Path, dev: bool, console: Arc<Console>, wipes: Arc<WipeChannels>,
    stop: Arc<AtomicBool>) -> EnclaveResult<()> {
    let path = lock_socket_path(socket_dir);
    let listener = ipc::bind(&path, SocketAccess::OwnerOnly)?;
    if !dev {
        use std::os::unix::fs::PermissionsExt;
        // Connect permission is public; only root can replace the socket.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .map_err(|e| err!(EIO, "SESSION_LOCK_SOCKET_MODE", "{e}"))?;
    }
    let me = ipc::geteuid();
    let admit = console.clone();
    let authenticator = Arc::new(move |peer: &PeerCredentials| authenticate(dev, me, &*admit, peer));
    let handler = Arc::new(lock_handler(dev, console, wipes));
    std::thread::Builder::new().name("session-lock".into()).spawn(move || {
        if let Err(error) = ipc::serve_with_authenticator::<SupervisorRequest, SupervisorResponse, _, _>(
            listener, authenticator, ipc::ServeLimits::default(), Arc::new(ipc::ServeStats::default()), handler, stop) {
            eprintln!("SESSION_LOCK_SOCKET_UNAVAILABLE reason={}", error.reason);
        }
    }).map_err(|e| err!(EIO, "SESSION_LOCK_SOCKET_START", "{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn mesh() -> PathBuf {
        std::env::temp_dir().join(format!("sl-{:x}", crate::rng::u64() as u32))
    }

    fn connect(path: &Path) -> ipc::Client {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match ipc::Client::connect(path, ipc::geteuid()) {
                Ok(client) => return client,
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                Err(error) => panic!("{error:?}"),
            }
        }
    }

    #[test]
    fn a_lock_on_its_own_socket_fans_the_wipe_out() {
        let dir = mesh();
        let stop = Arc::new(AtomicBool::new(false));
        let wipes = Arc::new(WipeChannels::new(&dir, true, None));
        start(&dir, true, wipes, stop.clone()).unwrap();
        let mut client = connect(&lock_socket_path(&dir));
        let SupervisorResponse::WipeCompleted(receipts) = client.call(&SupervisorRequest::SessionLocked).unwrap() else {
            panic!("not a wipe acknowledgement");
        };
        // No daemons run here: one receipt per target, each a miss.
        assert_eq!(receipts.len(), 5);
        assert!(receipts.iter().all(|r| r.trigger == WipeTrigger::SessionLocked && !r.success));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn the_lock_socket_serves_nothing_but_the_lock() {
        let dir = mesh();
        let stop = Arc::new(AtomicBool::new(false));
        start(&dir, true, Arc::new(WipeChannels::new(&dir, true, None)), stop.clone()).unwrap();
        let mut client = connect(&lock_socket_path(&dir));
        for request in [SupervisorRequest::Status, SupervisorRequest::WipeFanout(WipeTrigger::SystemSleep)] {
            let error = client.call::<_, SupervisorResponse>(&request).unwrap_err();
            assert!(error.is("SESSION_LOCK_SOCKET_ONLY"), "{error:?}");
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Production rules (the code-identity check itself needs a signed
    /// helper): the console user is read for every connection and request.
    fn console_at(user: Option<u32>) -> (Arc<Console>, Arc<std::sync::Mutex<Option<u32>>>) {
        let cell = Arc::new(std::sync::Mutex::new(user));
        let read = cell.clone();
        (Arc::new(move || *read.lock().unwrap()), cell)
    }

    #[test]
    fn leaving_a_user_wipes_and_arriving_does_not() {
        // Logout or switch to the login window, then a login.
        assert!(console_left(Some(501), None));
        assert!(!console_left(None, Some(502)));
        // A direct fast user switch.
        assert!(console_left(Some(501), Some(502)));
        // A screen lock keeps the console owner; the lock socket wipes that.
        assert!(!console_left(Some(501), Some(501)));
        assert!(!console_left(None, None));
    }

    #[test]
    fn a_console_watch_fans_out_once_per_departure() {
        let dir = mesh();
        let wipes = WipeChannels::new(&dir, true, None);
        let mut watch = ConsoleWatch::new(Some(501));
        assert_eq!(watch.observe(Some(501), &wipes), None);
        // No daemons here: the fan-out runs and reports incomplete.
        assert_eq!(watch.observe(None, &wipes), Some(false));
        assert_eq!(watch.observe(None, &wipes), None, "one wipe per departure");
        assert_eq!(watch.observe(Some(502), &wipes), None);
        assert_eq!(watch.observe(Some(501), &wipes), Some(false));
    }

    #[test]
    fn nobody_is_admitted_at_the_login_window() {
        let (console, _) = console_at(None);
        let peer = PeerCredentials::local(501, 20);
        assert!(authenticate(false, 0, &*console, &peer).unwrap_err().is("NO_CONSOLE_USER"));
    }

    #[test]
    fn after_a_user_switch_the_previous_users_lock_is_refused() {
        let (console, cell) = console_at(Some(501));
        let wipes = Arc::new(WipeChannels::new(&mesh(), true, None));
        let handler = lock_handler(false, console.clone(), wipes);
        // The new console user's policy names only the new UID.
        *cell.lock().unwrap() = Some(502);
        let error = handler(&PeerCredentials::local(501, 20), SupervisorRequest::SessionLocked).unwrap_err();
        assert!(error.is("SESSION_LOCK_CONSOLE_CHANGED"), "{error:?}");
        let error = authenticate(false, 0, &*console, &PeerCredentials::local(501, 20)).unwrap_err();
        assert!(!error.is("NO_CONSOLE_USER"), "refused as the wrong user: {error:?}");
        assert!(handler(&PeerCredentials::local(502, 20), SupervisorRequest::SessionLocked).is_ok());
    }

    #[test]
    fn production_admits_only_the_console_users_intent_helper() {
        let policy = lock_peer_policy(false, 0, 501);
        assert_eq!(policy.allowed_uids.iter().copied().collect::<Vec<_>>(), [501], "no daemon or root");
        assert_eq!(policy.code.get(&501), Some(&crate::codesign::CodeRequirement::intent()));
    }
}
