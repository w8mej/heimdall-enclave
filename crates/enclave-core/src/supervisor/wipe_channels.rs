//! Wipe fan-out over held, verified connections (option C, owner decision).
//!
//! The supervisor keeps one connection open to each of the five daemons,
//! verified (UID and code identity) when it was opened. A sleep, lock or yank
//! event then costs five small writes and reads instead of five fresh
//! connections, each with a code-signature check, so the fan-out fits its
//! bound: 1 s wall clock for every daemon to acknowledge its wipe.
//!
//! Identity at use: the kernel binds a connection to the process that
//! accepted it, and daemon sockets are close-on-exec, so a held connection
//! that is still open with nothing unread is the same verified process. A
//! dead or replaced daemon shows a hang-up; that connection is dropped and
//! the event takes the slow path (fresh verified connect) within the same
//! bound.
//!
//! A miss fails hard at `L2`/`L3`: a daemon that is alive but did not
//! acknowledge in time, or acknowledged with an error, is killed. Process
//! death is a guaranteed wipe of its memory, and launchd restarts it. A
//! daemon that already exited has nothing left to wipe.

use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::daemon::DaemonId;
use crate::error::EnclaveResult;
use crate::ipc::{self, Client, Reply};
use crate::power::{continuous_time_ns, WipeReceipt, WipeTrigger};

/// Every daemon must acknowledge its wipe within this bound (wall clock).
/// Owner decision 2026-12-01: 1 s, about three times the slowest measured
/// acknowledgement on the installed fleet (custody 336 ms; runner 102 ms,
/// CAS 88 ms, runtime 51 ms, ZK 13 ms; each covers the wipe and its journal
/// record). The first bound, 50 ms, killed all five daemons on every sleep.
pub const FANOUT_BOUND: Duration = Duration::from_secs(1);
/// Bound for re-opening a held connection outside an event.
const RECONNECT_BOUND: Duration = Duration::from_secs(2);

/// Fan-out order; receipts follow it.
pub(super) const TARGETS: [DaemonId; 5] = [
    DaemonId::ModelRunner,
    DaemonId::CustodyVault,
    DaemonId::AgentRuntime,
    DaemonId::ZkAuditor,
    DaemonId::SwarmSync,
];

#[derive(Serialize)]
enum RunnerZeroizeReq {
    Zeroize(RunnerZeroizeTrigger),
}
#[derive(Serialize)]
#[allow(dead_code)]
enum RunnerZeroizeTrigger {
    TaskExit,
    SystemWillSleep,
    ScreenLocked,
    YubiKeyRemoved,
    TaintExit,
}
#[derive(Serialize)]
enum CustodyTamperReq {
    Tamper(CustodyTamperEvent),
}
#[derive(Serialize)]
#[allow(dead_code)]
enum CustodyTamperEvent {
    UsbYank { docked: bool },
    ScreenLock,
    LidSleep,
    KeepaliveFailure,
}
#[derive(Serialize)]
enum UnitWipeReq {
    Wipe,
}

/// The wipe request `id` takes for `trigger`, encoded for the wire.
pub(super) fn wipe_request(id: DaemonId, trigger: WipeTrigger) -> EnclaveResult<Vec<u8>> {
    match id {
        DaemonId::ModelRunner => ipc::to_cbor(&RunnerZeroizeReq::Zeroize(match trigger {
            WipeTrigger::SystemSleep => RunnerZeroizeTrigger::SystemWillSleep,
            WipeTrigger::SessionLocked | WipeTrigger::ThunderboltHotPlugLocked => RunnerZeroizeTrigger::ScreenLocked,
            WipeTrigger::AuthenticatorYank => RunnerZeroizeTrigger::YubiKeyRemoved,
        })),
        DaemonId::CustodyVault => ipc::to_cbor(&CustodyTamperReq::Tamper(match trigger {
            WipeTrigger::SystemSleep => CustodyTamperEvent::LidSleep,
            WipeTrigger::SessionLocked | WipeTrigger::ThunderboltHotPlugLocked => CustodyTamperEvent::ScreenLock,
            WipeTrigger::AuthenticatorYank => CustodyTamperEvent::UsbYank { docked: false },
        })),
        _ => ipc::to_cbor(&UnitWipeReq::Wipe),
    }
}

/// `<socket_dir>/<daemon>/<daemon>.sock`.
pub(super) fn socket_path(socket_dir: &Path, id: DaemonId) -> PathBuf {
    socket_dir.join(id.dir_name()).join(format!("{}.sock", id.dir_name()))
}

/// Open and verify a connection to `id` (UID and code identity; the current
/// UID only in development).
pub(super) fn connect(socket_dir: &Path, dev: bool, id: DaemonId, timeout: Duration) -> EnclaveResult<Client> {
    let path = socket_path(socket_dir, id);
    if dev {
        Client::connect(&path, ipc::geteuid())
    } else {
        Client::connect_verified_deadline(&path, id.uid(), Some(&crate::codesign::CodeRequirement::daemon(id)), timeout)
    }
}

/// Send one encoded request and wait for its acknowledgement.
pub(super) fn exchange(client: &mut Client, request: &[u8], until: Instant) -> EnclaveResult<()> {
    send(client, request, until)?;
    receive(client, until)
}

fn send(client: &mut Client, request: &[u8], until: Instant) -> EnclaveResult<()> {
    client.set_timeout(Some(left(until)))?;
    ipc::write_frame(client.stream_mut(), request)
}

fn receive(client: &mut Client, until: Instant) -> EnclaveResult<()> {
    client.set_timeout(Some(left(until)))?;
    let frame = ipc::read_frame(client.stream_mut())?;
    match ipc::from_cbor::<Reply<serde::de::IgnoredAny>>(&frame)? {
        Reply::Ok(_) => Ok(()),
        Reply::Err(error) => Err(error),
    }
}

/// Time left before `until`, never zero (a zero socket timeout is invalid;
/// one microsecond expires at once).
fn left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now()).max(Duration::from_micros(1))
}

/// Open, with nothing unread: still the verified process. A hang-up, EOF or
/// stray bytes retire the connection.
fn alive(client: &mut Client) -> bool {
    let mut fd = libc::pollfd { fd: client.stream_mut().as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd for an fd the client owns; zero timeout.
    unsafe { libc::poll(&mut fd, 1, 0) == 0 }
}

/// How a fan-out ends a daemon that missed: `pid` when the held connection
/// names it, else by launchd label. True when the daemon was killed.
pub(super) type Killer = dyn Fn(DaemonId, Option<i32>) -> bool + Send + Sync;

/// The production killer: `SIGKILL` the verified peer, or ask launchd.
pub(super) fn kill_daemon(id: DaemonId, pid: Option<i32>) -> bool {
    if let Some(pid) = pid.filter(|pid| *pid > 1) {
        // SAFETY: plain kill(2) on the PID the held, verified connection names.
        return unsafe { libc::kill(pid, libc::SIGKILL) } == 0;
    }
    std::process::Command::new("/bin/launchctl")
        .args(["kill", "SIGKILL", &format!("system/{}", id.launchd_label())])
        .status()
        .is_ok_and(|status| status.success())
}

/// The result of one fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutOutcome {
    /// One receipt per target, in [`TARGETS`] order.
    pub receipts: Vec<WipeReceipt>,
    /// UIDs killed after a miss; their memory is gone with the process.
    pub killed: Vec<u32>,
}

impl FanoutOutcome {
    /// Every daemon either acknowledged its wipe or was killed.
    pub fn complete(&self) -> bool {
        self.receipts.len() == TARGETS.len()
            && self.receipts.iter().all(|r| r.success || r.killed)
    }
}

/// The supervisor's held wipe connections.
pub struct WipeChannels {
    socket_dir: PathBuf,
    dev: bool,
    bound: Duration,
    killer: Option<Box<Killer>>,
    held: Mutex<[Option<Client>; 5]>,
}

impl std::fmt::Debug for WipeChannels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WipeChannels").field("socket_dir", &self.socket_dir).field("dev", &self.dev)
            .field("kill_on_miss", &self.killer.is_some()).finish_non_exhaustive()
    }
}

impl WipeChannels {
    /// Channels for the daemons under `socket_dir`. `killer` is the kill on
    /// miss (`L2`/`L3`); `None` only reports a miss (`L1`, development).
    pub fn new(socket_dir: &Path, dev: bool, killer: Option<Box<Killer>>) -> Self {
        Self { socket_dir: socket_dir.to_path_buf(), dev, bound: FANOUT_BOUND, killer, held: Mutex::new(Default::default()) }
    }

    /// The same channels with a different acknowledgement bound (tests).
    #[cfg(test)]
    fn with_bound(mut self, bound: Duration) -> Self {
        self.bound = bound;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, [Option<Client>; 5]> {
        self.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Open any missing or dead held connection. Connecting (and verifying)
    /// happens outside the lock, so an event never waits on it.
    pub fn refresh(&self) {
        let missing: Vec<usize> = {
            let mut held = self.lock();
            held.iter_mut().enumerate()
                .filter_map(|(i, slot)| {
                    let live = slot.as_mut().is_some_and(alive);
                    if !live { *slot = None; }
                    (!live).then_some(i)
                })
                .collect()
        };
        for i in missing {
            if let Ok(client) = connect(&self.socket_dir, self.dev, TARGETS[i], RECONNECT_BOUND) {
                let mut held = self.lock();
                if held[i].is_none() { held[i] = Some(client); }
            }
        }
    }

    /// Wipe all five daemons within the acknowledgement bound ([`FANOUT_BOUND`]).
    pub fn fanout(&self, trigger: WipeTrigger) -> FanoutOutcome {
        let started = Instant::now();
        let until = started + self.bound;
        let mut held = self.lock();
        let mut slots: Vec<Slot> = Vec::with_capacity(TARGETS.len());
        // Phase 1: every request goes out before any reply is awaited, so
        // the daemons wipe in parallel.
        for (i, id) in TARGETS.iter().copied().enumerate() {
            let t_start = continuous_time_ns();
            let reused = held[i].take().and_then(|mut client| alive(&mut client).then_some(client));
            let path = if reused.is_some() { "held" } else { "reconnect" };
            let connected = match reused {
                Some(client) => Ok(client),
                None => connect(&self.socket_dir, self.dev, id, left(until)),
            };
            let state = match connected {
                Err(error) => SlotState::Unreached(error),
                Ok(mut client) => match wipe_request(id, trigger).and_then(|request| send(&mut client, &request, until)) {
                    Ok(()) => SlotState::Sent(client),
                    Err(error) => SlotState::Failed(client, error),
                },
            };
            slots.push(Slot { id, t_start, path, sent_us: started.elapsed().as_micros(), state });
        }
        // Phase 2: acknowledgements, all against the one deadline.
        let mut receipts = Vec::with_capacity(TARGETS.len());
        let mut killed = Vec::new();
        for (i, slot) in slots.into_iter().enumerate() {
            let (result, kept) = match slot.state {
                SlotState::Sent(mut client) => match receive(&mut client, until) {
                    Ok(()) => (Ok(()), Some(client)),
                    Err(error) => (Err((error, Some(client))), None),
                },
                SlotState::Failed(client, error) => (Err((error, Some(client))), None),
                SlotState::Unreached(error) => (Err((error, None)), None),
            };
            let t_end = continuous_time_ns();
            let success = result.is_ok();
            let mut was_killed = false;
            // Timing per target, from the start of the event: when its request
            // went out and when its acknowledgement (or the miss) came back.
            eprintln!("WIPE_FANOUT_TARGET uid={} trigger={trigger} path={} sent_us={} done_us={} ok={success}",
                slot.id.uid(), slot.path, slot.sent_us, started.elapsed().as_micros());
            if let Err((error, client)) = result {
                eprintln!("WIPE_FANOUT_TARGET_FAILED uid={} trigger={trigger} error={error}", slot.id.uid());
                if self.end_missed(slot.id, client) {
                    killed.push(slot.id.uid());
                    was_killed = true;
                }
            }
            held[i] = kept;
            receipts.push(WipeReceipt {
                daemon_uid: Some(slot.id.uid()),
                trigger,
                t_start_ns: slot.t_start,
                t_end_ns: t_end,
                duration_ns: t_end.saturating_sub(slot.t_start),
                cpu_us: 0,
                success,
                killed: was_killed,
            });
        }
        FanoutOutcome { receipts, killed }
    }

    /// Kill a daemon that missed, unless it already exited (nothing left to
    /// wipe) or kill on miss is off. True when it was killed.
    fn end_missed(&self, id: DaemonId, client: Option<Client>) -> bool {
        let Some(killer) = &self.killer else { return false };
        let pid = match client {
            Some(mut client) => {
                // A hang-up means the process is gone: no PID to reuse.
                if !alive(&mut client) && peer_exited(&mut client) { return false; }
                client.server.pid.or_else(|| client.server.audit_token.map(|token| token[5] as i32))
            }
            None => {
                // Never reached: no socket means no running daemon.
                if !socket_path(&self.socket_dir, id).exists() { return false; }
                None
            }
        };
        let done = killer(id, pid);
        eprintln!("WIPE_FANOUT_TARGET_KILLED uid={} pid={} killed={done}", id.uid(), pid.unwrap_or(-1));
        done
    }
}

/// The peer closed its end (EOF), as opposed to stray unread bytes.
fn peer_exited(client: &mut Client) -> bool {
    let mut fd = libc::pollfd { fd: client.stream_mut().as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd; zero timeout.
    let ready = unsafe { libc::poll(&mut fd, 1, 0) } == 1;
    ready && (fd.revents & libc::POLLHUP != 0 || {
        let mut byte = [0u8; 1];
        // SAFETY: MSG_PEEK reads nothing out of the stream.
        unsafe { libc::recv(fd.fd, byte.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) == 0 }
    })
}

struct Slot {
    id: DaemonId,
    t_start: u64,
    path: &'static str,
    sent_us: u128,
    state: SlotState,
}

enum SlotState {
    Sent(Client),
    Failed(Client, crate::error::EnclaveError),
    Unreached(crate::error::EnclaveError),
}

#[cfg(test)]
#[path = "wipe_channels_tests.rs"]
mod tests;
