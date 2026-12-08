//! FS-704 §5.5 deterministic `FlowGateFSM` core.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// States.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum FlowState {
    /// Compiling the `T1` directive.
    PlanCompileT1,
    /// Executing capabilities.
    CapabilityExec,
    /// Tool return wrapped as an opaque handle.
    OpaqueHandleSealed,
    /// `declassify_enum` gate.
    FidesJevGate,
    /// Hardware custody step-up.
    HwCustodyStepup,
    /// Child frame running.
    SubagentSpawn,
    /// `L3` heap frozen after a yank.
    L3HeapVmProtNone,
    /// Aborted.
    QuarantineAbort,
    /// Wiped.
    SterileWiped,
}

/// Events.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum FlowEvent {
    /// AST valid + Cedar static check + root token minted.
    PlanAccepted,
    /// Tool returned.
    ToolReturn,
    /// `declassify_enum` called on C3/C4 or T3.
    DeclassifyCalled,
    /// QIF under budget.
    QifUnderBudget,
    /// QIF over budget or raw write-down.
    QifOverBudget,
    /// A3/A4 chained co-signature verified.
    HwVerified,
    /// Denied / timeout / Biba violation.
    HwDenied,
    /// Spawn child.
    Spawn,
    /// Child completed.
    ChildComplete,
    /// `L3` yank.
    UsbYank,
    /// Docked silent re-attest within 250 ms.
    Reattested,
    /// Undocked or 250 ms elapsed.
    ReattestFailed,
    /// Lid sleep / screen lock.
    SleepOrLock,
}

/// Invalid transition error carrying the rejected `(state, event)` pair.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
pub struct InvalidTransition {
    /// State prior to rejection.
    pub from: FlowState,
    /// Rejected event.
    pub event: FlowEvent,
}

/// Pure `FlowGate` state machine.
#[derive(Clone)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
pub struct FlowGateCore {
    state: FlowState,
}

impl Default for FlowGateCore {
    fn default() -> Self {
        Self {
            state: FlowState::PlanCompileT1,
        }
    }
}

impl FlowGateCore {
    /// Create an FSM in a specific state.
    pub const fn from_state(state: FlowState) -> Self {
        Self { state }
    }

    /// Current state.
    pub const fn state(&self) -> FlowState {
        self.state
    }

    /// Apply an event; undefined transitions fail closed into `QuarantineAbort`.
    pub fn on_pure(&mut self, e: FlowEvent) -> Result<FlowState, InvalidTransition> {
        use FlowEvent as E;
        use FlowState as S;
        let next = match (self.state, e) {
            (S::PlanCompileT1, E::PlanAccepted) => S::CapabilityExec,
            (S::CapabilityExec, E::ToolReturn) => S::OpaqueHandleSealed,
            (S::OpaqueHandleSealed, E::ToolReturn) => S::OpaqueHandleSealed,
            (S::OpaqueHandleSealed, E::DeclassifyCalled) => S::FidesJevGate,
            (S::OpaqueHandleSealed, E::PlanAccepted) => S::CapabilityExec,
            (S::OpaqueHandleSealed, E::HwVerified) => S::CapabilityExec,
            (S::FidesJevGate, E::QifUnderBudget) => S::CapabilityExec,
            (S::FidesJevGate, E::QifOverBudget) => S::HwCustodyStepup,
            (S::HwCustodyStepup, E::HwVerified) => S::CapabilityExec,
            (S::HwCustodyStepup, E::HwDenied) => S::QuarantineAbort,
            (S::CapabilityExec, E::Spawn) => S::SubagentSpawn,
            (S::SubagentSpawn, E::ChildComplete) => S::CapabilityExec,
            (S::CapabilityExec, E::UsbYank) => S::L3HeapVmProtNone,
            (S::L3HeapVmProtNone, E::Reattested) => S::CapabilityExec,
            (S::L3HeapVmProtNone, E::ReattestFailed) => S::SterileWiped,
            (S::CapabilityExec, E::SleepOrLock) => S::SterileWiped,
            (S::OpaqueHandleSealed, E::SleepOrLock) => S::SterileWiped,
            (S::SterileWiped, E::PlanAccepted) => S::CapabilityExec,
            (s, ev) => {
                self.state = S::QuarantineAbort;
                return Err(InvalidTransition { from: s, event: ev });
            }
        };
        self.state = next;
        Ok(next)
    }
}
