//! # enclave-verified-core
//!
//! Pure `#![no_std]` verification core for `enclave-core`, extracted to Lean 4
//! via `charon` and `aeneas`.

#![no_std]
#![deny(missing_docs)]

pub mod custody_fsm;
pub mod flow_fsm;
pub mod label;
pub mod profile;
pub mod qif;

pub use custody_fsm::{
    CustodyEvent, CustodyLifecycleCore, CustodyState, InvalidCustodyTransition,
};
pub use flow_fsm::{FlowEvent, FlowGateCore, FlowState, InvalidTransition};
pub use label::{BibaViolation, Conf, Label, SlotKind, Taint};
pub use profile::{ActionClassLevel, ProfileLevel};
pub use qif::{admit_qif_charge, pool_cap_mb, QifBudgetError};
