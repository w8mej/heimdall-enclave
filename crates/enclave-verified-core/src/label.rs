//! FS-704 §3.1 strictly monotonic dual security lattice
//! `L = C x T`, where both axes increase with danger/sensitivity.
//!
//! * `l1 ⊑ l2  ⇔  c1 <= c2 ∧ t1 <= t2`
//! * `l1 ⊔ l2  =  (max(c1,c2), max(t1,t2))`   (join, least upper bound)
//! * `l1 ⊓ l2  =  (min(c1,c2), min(t1,t2))`   (meet, greatest lower bound)
//!
//! Bell-LaPadula "no write-down" on the confidentiality axis and the monotone
//! dual of Biba on the taint axis are expressed by [`Label::may_flow_to`] and
//! [`SlotKind::admit_pure`].

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Confidentiality sensitivity `C1 < C2 < C3 < C4`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum Conf {
    /// Public.
    C1 = 1,
    /// Internal.
    C2 = 2,
    /// Confidential.
    C3 = 3,
    /// Restricted PII / crown-jewel.
    C4 = 4,
}

/// Untrusted taint risk `T0 < T1 < T2 < T3`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum Taint {
    /// Signed system root (TUF manifests, Cedar policies, hardware-signed intents).
    T0 = 0,
    /// Short user directive (`UserTurnV1.directive_short` only).
    T1 = 1,
    /// Enclave-verified sanitizer output.
    T2 = 2,
    /// Untrusted external data (web, MCP tool output, attachments).
    T3 = 3,
}

impl Conf {
    /// All levels in ascending order.
    pub const ALL: [Conf; 4] = [Conf::C1, Conf::C2, Conf::C3, Conf::C4];

    /// Numeric rank 1..=4.
    pub const fn rank(self) -> u8 {
        match self {
            Conf::C1 => 1,
            Conf::C2 => 2,
            Conf::C3 => 3,
            Conf::C4 => 4,
        }
    }

    /// Partial order `self <= other`.
    pub const fn leq(self, other: Conf) -> bool {
        self.rank() <= other.rank()
    }

    /// Join `max(self, other)`.
    pub const fn join(self, other: Conf) -> Conf {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// Meet `min(self, other)`.
    pub const fn meet(self, other: Conf) -> Conf {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }
}

impl Taint {
    /// All levels in ascending order.
    pub const ALL: [Taint; 4] = [Taint::T0, Taint::T1, Taint::T2, Taint::T3];

    /// Numeric rank 0..=3.
    pub const fn rank(self) -> u8 {
        match self {
            Taint::T0 => 0,
            Taint::T1 => 1,
            Taint::T2 => 2,
            Taint::T3 => 3,
        }
    }

    /// Partial order `self <= other`.
    pub const fn leq(self, other: Taint) -> bool {
        self.rank() <= other.rank()
    }

    /// Join `max(self, other)`.
    pub const fn join(self, other: Taint) -> Taint {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// Meet `min(self, other)`.
    pub const fn meet(self, other: Taint) -> Taint {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }
}

/// A point `(c, t)` of the product lattice.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Label {
    /// Confidentiality.
    pub c: Conf,
    /// Taint.
    pub t: Taint,
}

impl Label {
    /// Bottom element `(C1, T0)`.
    pub const BOTTOM: Label = Label {
        c: Conf::C1,
        t: Taint::T0,
    };
    /// Top element `(C4, T3)`.
    pub const TOP: Label = Label {
        c: Conf::C4,
        t: Taint::T3,
    };
    /// Default attachment label `(C3, T3)` (FS-704 §3.1.1).
    pub const ATTACHMENT_DEFAULT: Label = Label {
        c: Conf::C3,
        t: Taint::T3,
    };
    /// Label of the short user directive `(C1, T1)`.
    pub const DIRECTIVE: Label = Label {
        c: Conf::C1,
        t: Taint::T1,
    };

    /// Construct a label.
    pub const fn new(c: Conf, t: Taint) -> Self {
        Self { c, t }
    }

    /// Partial order `self ⊑ other`.
    pub const fn leq(self, other: Label) -> bool {
        self.c.leq(other.c) && self.t.leq(other.t)
    }

    /// Join (least upper bound).
    pub const fn join(self, other: Label) -> Label {
        Label {
            c: self.c.join(other.c),
            t: self.t.join(other.t),
        }
    }

    /// Meet (greatest lower bound).
    pub const fn meet(self, other: Label) -> Label {
        Label {
            c: self.c.meet(other.c),
            t: self.t.meet(other.t),
        }
    }

    /// Join over a slice, starting from `floor` (the tool's intrinsic floor).
    pub fn join_slice(floor: Label, items: &[Label]) -> Label {
        let mut acc = floor;
        let mut i = 0;
        while i < items.len() {
            acc = acc.join(items[i]);
            i += 1;
        }
        acc
    }

    /// Join over an iterator, starting from `floor` (the tool's intrinsic floor).
    #[cfg(feature = "iter")]
    pub fn join_all<I: IntoIterator<Item = Label>>(floor: Label, it: I) -> Label {
        it.into_iter().fold(floor, Label::join)
    }

    /// Bell-LaPadula no-write-down: a value may reach a sink only if `c_val <= c_sink`.
    pub const fn may_flow_to(self, sink_clearance: Conf) -> bool {
        self.c.leq(sink_clearance)
    }

    /// Every lattice element (16 points), for exhaustive law checking.
    #[cfg(feature = "iter")]
    pub fn all() -> impl Iterator<Item = Label> {
        Conf::ALL
            .into_iter()
            .flat_map(|c| Taint::ALL.into_iter().map(move |t| Label { c, t }))
    }
}

/// Pure Biba admission error: untrusted `T3` value in an `AstStructural` slot.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
pub struct BibaViolation;

/// The role a value occupies in a compiled plan or tool call (FS-704 §3.1 Axis 2).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "derive_extra", derive(Debug, Hash))]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
pub enum SlotKind {
    /// Control flow, tool-name selection, SQL/shell/path AST templates.
    AstStructural,
    /// Opaque bound literal value slot.
    BoundLiteral,
}

impl SlotKind {
    /// Pure Biba admission check: `T3` never occupies an `AST_STRUCTURAL` slot.
    pub const fn admit_pure(self, lbl: Label) -> Result<(), BibaViolation> {
        match self {
            SlotKind::AstStructural if lbl.t.rank() >= Taint::T3.rank() => Err(BibaViolation),
            _ => Ok(()),
        }
    }
}
