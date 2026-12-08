//! FS-703 §5.5 deterministic `CustodyLifecycleFSM`.
//!
//! Core state-machine types and transitions live in
//! [`enclave_verified_core::custody_fsm`] so they can be extracted directly to
//! Lean 4 via Charon and Aeneas.

use enclave_core::error::EnclaveResult;
use enclave_core::fail;
use enclave_core::profile::Profile;
use enclave_verified_core::custody_fsm::{CustodyLifecycleCore, InvalidCustodyTransition};
use enclave_verified_core::profile::ProfileLevel;

pub use enclave_verified_core::custody_fsm::{CustodyEvent, CustodyState};

fn to_profile_level(profile: Profile) -> ProfileLevel {
    match profile {
        Profile::L1 => ProfileLevel::L1,
        Profile::L2 => ProfileLevel::L2,
        Profile::L3 => ProfileLevel::L3,
    }
}

fn from_profile_level(level: ProfileLevel) -> Profile {
    match level {
        ProfileLevel::L1 => Profile::L1,
        ProfileLevel::L2 => Profile::L2,
        ProfileLevel::L3 => Profile::L3,
    }
}

/// The FSM.
#[derive(Debug, Clone)]
pub struct CustodyLifecycle {
    inner: CustodyLifecycleCore,
}

impl CustodyLifecycle {
    /// Boot into `STERILE_LOCKED`.
    pub fn boot(profile: Profile) -> Self {
        Self {
            inner: CustodyLifecycleCore::boot(to_profile_level(profile)),
        }
    }
    /// Current state.
    pub fn state(&self) -> CustodyState {
        self.inner.state()
    }
    /// Apply an event; undefined transitions fail closed and leave the state unchanged.
    pub fn on(&mut self, e: CustodyEvent) -> EnclaveResult<CustodyState> {
        match self.inner.on_pure(e) {
            Ok(next) => Ok(next),
            Err(InvalidCustodyTransition {
                from,
                event,
                profile,
            }) => {
                let p = from_profile_level(profile);
                fail!(
                    EPERM,
                    "CUSTODY_FSM_INVALID_TRANSITION",
                    "{from:?} --{event:?}--> ? in {p}"
                );
            }
        }
    }
    /// Whether a detokenization key may be resident.
    pub fn detok_key_resident(&self) -> bool {
        self.inner.detok_key_resident()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l3_yank_paths() {
        let mut f = CustodyLifecycle::boot(Profile::L3);
        f.on(CustodyEvent::DualCustodyUnlock).unwrap();
        f.on(CustodyEvent::UsbYank).unwrap();
        assert!(!f.detok_key_resident());
        assert!(f.on(CustodyEvent::ReattestOk).is_err());
        assert_eq!(f.state(), CustodyState::L3VmProtNoneFreeze);
        assert!(f.on(CustodyEvent::DualCustodyUnlock).is_err());
        assert_eq!(
            f.on(CustodyEvent::ReattestFailed).unwrap(),
            CustodyState::SterileLocked
        );
        f.on(CustodyEvent::DualCustodyUnlock).unwrap();
        assert!(f.detok_key_resident());
    }

    #[test]
    fn l2_windows_and_invalid_transitions() {
        let mut f = CustodyLifecycle::boot(Profile::L2);
        assert!(f.on(CustodyEvent::A3Unwrap).is_err());
        f.on(CustodyEvent::PublicIngestInit).unwrap();
        assert!(!f.detok_key_resident());
        f.on(CustodyEvent::A4Unwrap).unwrap();
        assert!(f.on(CustodyEvent::A3Unwrap).is_err(), "no nested windows");
        f.on(CustodyEvent::BoundedCallComplete).unwrap();
        assert_eq!(f.state(), CustodyState::L2TokenizeOnlyAirplane);
        // Profile mismatch.
        let mut g = CustodyLifecycle::boot(Profile::L1);
        assert!(g.on(CustodyEvent::DualCustodyUnlock).is_err());
    }
}
