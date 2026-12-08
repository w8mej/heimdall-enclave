//! Cumulative profiles `L1 ⊂ L2 ⊂ L3` and action classes `A1 < A2 < A3 < A4`
//! (FS-702 §3.2, FS-703 §3.1).

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Security profile level. Larger is stricter; profiles only ever ratchet upward.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ProfileLevel {
    /// Startup zero-ops / `sep-biometric`.
    L1 = 1,
    /// Enterprise mesh / `step-up-yubikey`.
    L2 = 2,
    /// Classified enclave / `dual-custody-deadman`.
    L3 = 3,
}

impl ProfileLevel {
    /// Numeric profile rank `1..=3`.
    pub const fn number(self) -> u8 {
        match self {
            ProfileLevel::L1 => 1,
            ProfileLevel::L2 => 2,
            ProfileLevel::L3 => 3,
        }
    }

    /// Maximum (stricter) of two profiles.
    pub const fn max_level(self, other: ProfileLevel) -> ProfileLevel {
        if self.number() >= other.number() {
            self
        } else {
            other
        }
    }

    /// Partial order `self <= other`.
    pub const fn leq(self, other: ProfileLevel) -> bool {
        self.number() <= other.number()
    }

    /// Anti-downgrade floor: `max(workstation, tuf_manifest, hints...)`.
    pub fn effective(
        workstation: ProfileLevel,
        tuf_manifest: ProfileLevel,
        hints: &[ProfileLevel],
    ) -> ProfileLevel {
        let mut acc = workstation.max_level(tuf_manifest);
        let mut i = 0;
        while i < hints.len() {
            acc = acc.max_level(hints[i]);
            i += 1;
        }
        acc
    }
}

/// Action sensitivity class.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ActionClassLevel {
    /// Routine tokenized.
    A1 = 1,
    /// Elevated session.
    A2 = 2,
    /// Critical intent.
    A3 = 3,
    /// Extreme / break-glass.
    A4 = 4,
}

impl ActionClassLevel {
    /// Numeric action class rank `1..=4`.
    pub const fn number(self) -> u8 {
        match self {
            ActionClassLevel::A1 => 1,
            ActionClassLevel::A2 => 2,
            ActionClassLevel::A3 => 3,
            ActionClassLevel::A4 => 4,
        }
    }
}
