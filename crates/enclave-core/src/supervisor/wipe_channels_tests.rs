use super::*;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// How a fake daemon answers a wipe.
#[derive(Clone, Copy)]
enum Answer {
    Ack,
    Slow(Duration),
    Refuse,
}

/// One fake daemon on `<dir>/<daemon>/<daemon>.sock`, serving frames on each
/// connection until it is stopped.
struct FakeDaemon {
    accepts: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    path: PathBuf,
}

impl FakeDaemon {
    fn start(dir: &Path, id: DaemonId, answer: Answer) -> Self {
        let path = socket_path(dir, id);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (accepts, stop) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (counted, stopped) = (accepts.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                stream.set_nonblocking(false).unwrap();
                let stopped = stopped.clone();
                std::thread::spawn(move || {
                    while ipc::read_frame(&mut stream).is_ok() {
                        if stopped.load(Ordering::SeqCst) {
                            return;
                        }
                        let reply = match answer {
                            Answer::Ack => Reply::Ok("wiped".to_string()),
                            Answer::Slow(delay) => {
                                std::thread::sleep(delay);
                                Reply::Ok("wiped".to_string())
                            }
                            Answer::Refuse => Reply::Err(crate::err!(EIO, "CUSTODY_TARGET_STALE")),
                        };
                        if ipc::write_frame(&mut stream, &ipc::to_cbor(&reply).unwrap()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            accepts,
            stop,
            path,
        }
    }

    /// Accepted connections, once the accept loop has caught up with the
    /// listen backlog (a connect completes before `accept` counts it).
    fn accepts(&self) -> usize {
        let until = Instant::now() + Duration::from_millis(200);
        let mut last = self.accepts.load(Ordering::SeqCst);
        while Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
            let now = self.accepts.load(Ordering::SeqCst);
            if now == last {
                break;
            }
            last = now;
        }
        last
    }

    /// The daemon exits: its socket goes away and held connections close.
    fn exit(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(&self.path);
    }
}

fn mesh(answers: [Answer; 5]) -> (PathBuf, Vec<FakeDaemon>) {
    let dir = std::env::temp_dir().join(format!("depot-wc-{:x}", crate::rng::u64()));
    let daemons = TARGETS
        .iter()
        .zip(answers)
        .map(|(id, answer)| FakeDaemon::start(&dir, *id, answer))
        .collect();
    (dir, daemons)
}

/// A killer that records instead of signalling (the fake daemons live in
/// this test process).
type KillCalls = Arc<Mutex<Vec<(DaemonId, Option<i32>)>>>;

fn recording_killer() -> (Box<Killer>, KillCalls) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    (
        Box::new(move |id, pid| {
            seen.lock().unwrap().push((id, pid));
            true
        }),
        calls,
    )
}

const ALL_ACK: [Answer; 5] = [Answer::Ack; 5];
/// A short bound keeps the tests fast; production uses [`FANOUT_BOUND`].
const BOUND: Duration = Duration::from_millis(50);

#[test]
fn the_production_bound_covers_the_slowest_measured_daemon() {
    // Custody acknowledged a sleep wipe in 336 ms on the installed fleet;
    // keep at least twice that as headroom.
    assert!(FANOUT_BOUND >= Duration::from_millis(2 * 336));
}

#[test]
fn every_daemon_acknowledges_over_the_held_connections() {
    let (dir, daemons) = mesh(ALL_ACK);
    let (killer, calls) = recording_killer();
    let channels = WipeChannels::new(&dir, true, Some(killer)).with_bound(BOUND);
    channels.refresh();
    for trigger in [WipeTrigger::SystemSleep, WipeTrigger::SessionLocked] {
        let outcome = channels.fanout(trigger);
        assert!(outcome.complete(), "{outcome:?}");
        assert!(outcome
            .receipts
            .iter()
            .all(|r| r.success && r.trigger == trigger));
        let uids: Vec<_> = outcome
            .receipts
            .iter()
            .map(|r| r.daemon_uid.unwrap())
            .collect();
        assert_eq!(uids, TARGETS.map(DaemonId::uid).to_vec());
    }
    // Two events, one connection each: the held channel was reused, so no
    // event paid for a fresh connect and verification.
    assert!(daemons.iter().all(|d| d.accepts() == 1));
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn a_slow_daemon_is_killed_and_the_fanout_keeps_its_bound() {
    let mut answers = ALL_ACK;
    answers[1] = Answer::Slow(Duration::from_millis(400));
    let (dir, _daemons) = mesh(answers);
    let (killer, calls) = recording_killer();
    let channels = WipeChannels::new(&dir, true, Some(killer)).with_bound(BOUND);
    channels.refresh();
    let started = Instant::now();
    let outcome = channels.fanout(WipeTrigger::SystemSleep);
    let took = started.elapsed();
    assert!(took < BOUND + Duration::from_millis(100), "took {took:?}");
    assert!(!outcome.receipts[1].success);
    assert!(
        outcome.receipts[1].killed,
        "the receipt says how the wipe completed"
    );
    assert!(outcome
        .receipts
        .iter()
        .enumerate()
        .all(|(i, r)| i == 1 || !r.killed));
    assert_eq!(outcome.killed, vec![DaemonId::CustodyVault.uid()]);
    assert!(
        outcome.complete(),
        "the killed daemon's memory is gone with it"
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0],
        (DaemonId::CustodyVault, Some(std::process::id() as i32)),
        "the verified peer's PID"
    );
}

#[test]
fn a_daemon_that_refuses_its_wipe_is_killed() {
    let mut answers = ALL_ACK;
    answers[1] = Answer::Refuse;
    let (dir, _daemons) = mesh(answers);
    let (killer, calls) = recording_killer();
    let channels = WipeChannels::new(&dir, true, Some(killer)).with_bound(BOUND);
    channels.refresh();
    let outcome = channels.fanout(WipeTrigger::SystemSleep);
    assert_eq!(outcome.killed, vec![DaemonId::CustodyVault.uid()]);
    assert!(outcome.complete());
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn a_restarted_daemon_is_reached_on_the_slow_path() {
    let (dir, mut daemons) = mesh(ALL_ACK);
    let (killer, calls) = recording_killer();
    let channels = WipeChannels::new(&dir, true, Some(killer)).with_bound(BOUND);
    channels.refresh();
    // The runtime restarts: its held connection is dead, a new process
    // listens on the same socket.
    daemons.remove(2).exit();
    std::thread::sleep(Duration::from_millis(20));
    let restarted = FakeDaemon::start(&dir, DaemonId::AgentRuntime, Answer::Ack);
    let outcome = channels.fanout(WipeTrigger::SessionLocked);
    assert!(outcome.receipts.iter().all(|r| r.success), "{outcome:?}");
    assert_eq!(restarted.accepts(), 1);
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn a_daemon_that_exited_is_not_killed() {
    let (dir, mut daemons) = mesh(ALL_ACK);
    let (killer, calls) = recording_killer();
    let channels = WipeChannels::new(&dir, true, Some(killer)).with_bound(BOUND);
    channels.refresh();
    daemons.remove(4).exit();
    std::thread::sleep(Duration::from_millis(20));
    let outcome = channels.fanout(WipeTrigger::AuthenticatorYank);
    assert!(!outcome.receipts[4].success);
    assert!(!outcome.receipts[4].killed);
    assert!(outcome.killed.is_empty());
    assert!(
        calls.lock().unwrap().is_empty(),
        "no PID to reuse, no socket to reach"
    );
}

#[test]
fn without_kill_on_miss_a_slow_daemon_leaves_the_fanout_incomplete() {
    let mut answers = ALL_ACK;
    answers[0] = Answer::Slow(Duration::from_millis(400));
    let (dir, _daemons) = mesh(answers);
    let channels = WipeChannels::new(&dir, true, None).with_bound(BOUND);
    channels.refresh();
    let outcome = channels.fanout(WipeTrigger::SystemSleep);
    assert!(!outcome.receipts[0].success);
    assert!(outcome.killed.is_empty());
    assert!(!outcome.complete());
}

#[test]
fn a_later_event_reconnects_after_a_miss() {
    let mut answers = ALL_ACK;
    answers[3] = Answer::Slow(Duration::from_millis(120));
    let (dir, daemons) = mesh(answers);
    let channels = WipeChannels::new(&dir, true, None).with_bound(BOUND);
    channels.refresh();
    assert!(!channels.fanout(WipeTrigger::SystemSleep).receipts[3].success);
    // The missed connection was dropped mid-reply; the refresher opens a
    // fresh one rather than reading a stale acknowledgement.
    std::thread::sleep(Duration::from_millis(200));
    channels.refresh();
    assert_eq!(daemons[3].accepts(), 2);
}

#[test]
fn only_a_killed_receipt_carries_the_killed_field_on_the_wire() {
    let (dir, _daemons) = mesh(ALL_ACK);
    let channels = WipeChannels::new(&dir, true, None).with_bound(BOUND);
    channels.refresh();
    let mut receipt = channels
        .fanout(WipeTrigger::SessionLocked)
        .receipts
        .remove(0);
    let plain = ipc::to_cbor(&receipt).unwrap();
    assert!(
        !plain.windows(6).any(|w| w == b"killed"),
        "unchanged for helpers that predate the field"
    );
    receipt.success = false;
    receipt.killed = true;
    let decoded: WipeReceipt = ipc::from_cbor(&ipc::to_cbor(&receipt).unwrap()).unwrap();
    assert!(decoded.killed && !decoded.success);
    let old: WipeReceipt = ipc::from_cbor(&plain).unwrap();
    assert!(!old.killed);
}
