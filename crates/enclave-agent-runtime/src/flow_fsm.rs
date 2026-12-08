//! FS-704 §5.5 deterministic `FlowGateFSM`.
//!
//! Core state-machine types and transitions live in
//! [`enclave_verified_core::flow_fsm`] so they can be extracted directly to
//! Lean 4 via Charon and Aeneas.

#![forbid(unsafe_code)]

use enclave_core::error::EnclaveResult;
use enclave_core::fail;
use enclave_verified_core::flow_fsm::{FlowGateCore, InvalidTransition};

pub use enclave_verified_core::flow_fsm::{FlowEvent, FlowState};

/// The FSM.
#[derive(Debug, Clone, Default)]
pub struct FlowGate {
    inner: FlowGateCore,
}

impl FlowGate {
    /// Create an FSM in a specific state (for service recovery & verification).
    pub fn from_state(state: FlowState) -> Self {
        Self {
            inner: FlowGateCore::from_state(state),
        }
    }

    /// Current state.
    pub fn state(&self) -> FlowState {
        self.inner.state()
    }

    /// Apply an event; undefined transitions fail closed into `QUARANTINE_ABORT`.
    pub fn on(&mut self, e: FlowEvent) -> EnclaveResult<FlowState> {
        match self.inner.on_pure(e) {
            Ok(next) => Ok(next),
            Err(InvalidTransition { from, event }) => {
                fail!(
                    EPERM,
                    "FLOW_FSM_INVALID_TRANSITION",
                    "{from:?} --{event:?}-->"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_and_step_up() {
        let mut f = FlowGate::default();
        for e in [
            FlowEvent::PlanAccepted,
            FlowEvent::ToolReturn,
            FlowEvent::DeclassifyCalled,
            FlowEvent::QifOverBudget,
            FlowEvent::HwVerified,
        ] {
            f.on(e).unwrap();
        }
        assert_eq!(f.state(), FlowState::CapabilityExec);
        f.on(FlowEvent::UsbYank).unwrap();
        assert_eq!(
            f.on(FlowEvent::ReattestFailed).unwrap(),
            FlowState::SterileWiped
        );
    }

    #[test]
    fn invalid_transition_quarantines() {
        let mut f = FlowGate::default();
        assert!(f.on(FlowEvent::HwVerified).is_err());
        assert_eq!(f.state(), FlowState::QuarantineAbort);
    }
}
