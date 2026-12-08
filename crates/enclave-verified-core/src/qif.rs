//! Quantitative information-flow (QIF) pure budget and cap arithmetic
//! (FS-701 §4.1.2, FS-704 §3.2).

use crate::label::Conf;
use crate::profile::ProfileLevel;

/// Default per-entity budget (12.0 bits).
pub const DEFAULT_ENTITY_CAP_MB: i64 = 12_000;
/// Global unstructured pool cap in `L1`/`L2` (and for `C3` in `L3`).
pub const GLOBAL_POOL_CAP_MB: i64 = 12_000;
/// Global unstructured pool cap for `C4` in `L3`.
pub const GLOBAL_POOL_C4_L3_CAP_MB: i64 = 4_000;
/// Sliding window length in milliseconds (24h).
pub const WINDOW_MS: u64 = 24 * 3_600_000;

/// Global unstructured pool cap for `(prof, conf)`.
pub const fn pool_cap_mb(prof: ProfileLevel, conf: Conf) -> i64 {
    match (prof, conf) {
        (ProfileLevel::L3, Conf::C4) => GLOBAL_POOL_C4_L3_CAP_MB,
        _ => GLOBAL_POOL_CAP_MB,
    }
}

/// Pure QIF charge admission error.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug))]
pub enum QifBudgetError {
    /// Negative `used_mb`, `charge_mb`, or `cap_mb`.
    NegativeInput,
    /// `used_mb + charge_mb` overflowed `i64`.
    ArithmeticOverflow,
    /// `used_mb + charge_mb > cap_mb`.
    OverBudget,
}

/// Pure, overflow-safe QIF charge admission check.
///
/// Succeeds with the new cumulative total `used_mb + charge_mb` if and only if
/// all inputs are non-negative, addition does not overflow `i64`, and the
/// resulting total does not exceed `cap_mb`.
pub const fn admit_qif_charge(
    used_mb: i64,
    charge_mb: i64,
    cap_mb: i64,
) -> Result<i64, QifBudgetError> {
    if used_mb < 0 || charge_mb < 0 || cap_mb < 0 {
        return Err(QifBudgetError::NegativeInput);
    }
    match used_mb.checked_add(charge_mb) {
        Some(total) if total <= cap_mb => Ok(total),
        Some(_) => Err(QifBudgetError::OverBudget),
        None => Err(QifBudgetError::ArithmeticOverflow),
    }
}
