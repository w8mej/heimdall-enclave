//! FS-703 §5.5 deterministic `CustodyLifecycleFSM` core.

use crate::profile::ProfileLevel;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// States.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CustodyState {
    /// Boot / cold RAM.
    SterileLocked,
    /// `L1` active.
    L1SepActive,
    /// `L2` tokenize-only (no detokenization key in RAM).
    L2TokenizeOnlyAirplane,
    /// `L2` single-row `A3` window.
    L2A3DetokWindow,
    /// `L2` bulk `A4` window.
    L2A4BulkWindow,
    /// `L3` 2-of-2 active.
    L3DualCustodyActive,
    /// `L3` pages frozen after a yank.
    L3VmProtNoneFreeze,
}

/// Events.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CustodyEvent {
    /// SEP ECDH unwrap at boot (`L1`).
    SepUnwrap,
    /// HPKE public-ingest initialised (`L2`).
    PublicIngestInit,
    /// Chained Touch ID -> YubiKey unwrap of `Envelope_A3`.
    A3Unwrap,
    /// Chained unwrap of `Envelope_A4`.
    A4Unwrap,
    /// Bounded call complete -> zeroize tier key.
    BoundedCallComplete,
    /// `L3` morning 2-of-2 unlock.
    DualCustodyUnlock,
    /// `kIOTerminatedNotification`.
    UsbYank,
    /// Legacy recovery signal; rejected while optional YKD-05 recovery is disabled.
    ReattestOk,
    /// Scrubbing completed after cancellation; fresh authorization is required.
    ReattestFailed,
    /// Lid sleep / screen lock / keep-alive failure.
    SleepOrLock,
}

/// Rejected `(state, event, profile)` transition.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
pub struct InvalidCustodyTransition {
    /// State prior to rejection (preserved on error).
    pub from: CustodyState,
    /// Rejected event.
    pub event: CustodyEvent,
    /// Active profile.
    pub profile: ProfileLevel,
}

/// Pure `CustodyLifecycle` FSM.
#[derive(Clone)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
pub struct CustodyLifecycleCore {
    profile: ProfileLevel,
    state: CustodyState,
}

impl CustodyLifecycleCore {
    /// Boot into `SterileLocked`.
    pub const fn boot(profile: ProfileLevel) -> Self {
        Self {
            profile,
            state: CustodyState::SterileLocked,
        }
    }

    /// Construct from an explicit `(profile, state)` pair.
    pub const fn from_parts(profile: ProfileLevel, state: CustodyState) -> Self {
        Self { profile, state }
    }

    /// Active profile.
    pub const fn profile(&self) -> ProfileLevel {
        self.profile
    }

    /// Current state.
    pub const fn state(&self) -> CustodyState {
        self.state
    }

    /// Apply an event; undefined transitions fail closed and leave `self.state` unchanged.
    pub fn on_pure(&mut self, e: CustodyEvent) -> Result<CustodyState, InvalidCustodyTransition> {
        use CustodyEvent as E;
        use CustodyState as S;
        let next = match (self.state, e, self.profile) {
            (S::SterileLocked, E::SepUnwrap, ProfileLevel::L1) => S::L1SepActive,
            (S::SterileLocked, E::PublicIngestInit, ProfileLevel::L2) => {
                S::L2TokenizeOnlyAirplane
            }
            (S::L2TokenizeOnlyAirplane, E::A3Unwrap, _) => S::L2A3DetokWindow,
            (S::L2TokenizeOnlyAirplane, E::A4Unwrap, _) => S::L2A4BulkWindow,
            (S::L2A3DetokWindow | S::L2A4BulkWindow, E::BoundedCallComplete, _) => {
                S::L2TokenizeOnlyAirplane
            }
            (S::SterileLocked, E::DualCustodyUnlock, ProfileLevel::L3) => S::L3DualCustodyActive,
            (S::L3DualCustodyActive, E::UsbYank, _) => S::L3VmProtNoneFreeze,
            (S::L3VmProtNoneFreeze, E::ReattestFailed | E::SleepOrLock, _) => S::SterileLocked,
            (S::L3DualCustodyActive | S::L1SepActive, E::SleepOrLock, _) => S::SterileLocked,
            (S::L2A3DetokWindow | S::L2A4BulkWindow, E::SleepOrLock, _) => {
                S::L2TokenizeOnlyAirplane
            }
            (s, ev, p) => {
                return Err(InvalidCustodyTransition {
                    from: s,
                    event: ev,
                    profile: p,
                });
            }
        };
        self.state = next;
        Ok(next)
    }

    /// Whether a detokenization key may be resident.
    pub const fn detok_key_resident(&self) -> bool {
        matches!(
            self.state,
            CustodyState::L2A3DetokWindow
                | CustodyState::L2A4BulkWindow
                | CustodyState::L3DualCustodyActive
                | CustodyState::L1SepActive
        )
    }
}
