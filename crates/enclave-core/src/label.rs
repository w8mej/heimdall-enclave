//! FS-704 §3.1 strictly monotonic dual security lattice
//! `L = C x T`, where both axes increase with danger/sensitivity.
//!
//! Core lattice types and pure operations live in [`enclave_verified_core::label`]
//! so they can be extracted directly to Lean 4 via Charon and Aeneas.

use crate::error::EnclaveResult;
use crate::fail;

pub use enclave_verified_core::label::{BibaViolation, Conf, Label, SlotKind, Taint};

/// Parse `"C1".."C4"` into [`Conf`].
pub fn parse_conf(s: &str) -> EnclaveResult<Conf> {
    Ok(match s {
        "C1" => Conf::C1,
        "C2" => Conf::C2,
        "C3" => Conf::C3,
        "C4" => Conf::C4,
        _ => fail!(EINVAL, "BAD_CONF_LABEL", "{s:?}"),
    })
}

/// Parse `"T0".."T3"` into [`Taint`].
pub fn parse_taint(s: &str) -> EnclaveResult<Taint> {
    Ok(match s {
        "T0" => Taint::T0,
        "T1" => Taint::T1,
        "T2" => Taint::T2,
        "T3" => Taint::T3,
        _ => fail!(EINVAL, "BAD_TAINT_LABEL", "{s:?}"),
    })
}

/// Biba admission: `T3` (and anything above `T2`) never occupies an
/// `AST_STRUCTURAL` slot. Fails closed with `EPERM: T3_BIBA_VIOLATION`.
pub fn admit_slot(slot: SlotKind, label: Label) -> EnclaveResult<()> {
    match slot.admit_pure(label) {
        Ok(()) => Ok(()),
        Err(BibaViolation) => fail!(
            EPERM,
            "T3_BIBA_VIOLATION",
            "T3 value in AST_STRUCTURAL slot"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_laws_hold_exhaustively() {
        for a in Label::all() {
            assert!(a.leq(a), "reflexive");
            assert_eq!(a.join(a), a, "join idempotent");
            assert_eq!(a.meet(a), a, "meet idempotent");
            assert!(Label::BOTTOM.leq(a) && a.leq(Label::TOP));
            for b in Label::all() {
                assert_eq!(a.join(b), b.join(a), "join commutative");
                assert_eq!(a.meet(b), b.meet(a), "meet commutative");
                assert!(a.leq(a.join(b)) && b.leq(a.join(b)), "join is upper bound");
                assert!(a.meet(b).leq(a) && a.meet(b).leq(b), "meet is lower bound");
                assert_eq!(a.join(a.meet(b)), a, "absorption 1");
                assert_eq!(a.meet(a.join(b)), a, "absorption 2");
                if a.leq(b) && b.leq(a) {
                    assert_eq!(a, b, "antisymmetric");
                }
                for c in Label::all() {
                    assert_eq!(a.join(b).join(c), a.join(b.join(c)), "join associative");
                    if a.leq(b) && b.leq(c) {
                        assert!(a.leq(c), "transitive");
                    }
                    // least upper bound
                    if a.leq(c) && b.leq(c) {
                        assert!(a.join(b).leq(c));
                    }
                }
            }
        }
    }

    #[test]
    fn join_is_monotone_never_decreases() {
        for a in Label::all() {
            for b in Label::all() {
                let j = a.join(b);
                assert!(j.c >= a.c && j.t >= a.t);
            }
        }
    }

    #[test]
    fn biba_rejects_t3_in_ast_slot() {
        let e = admit_slot(SlotKind::AstStructural, Label::new(Conf::C1, Taint::T3)).unwrap_err();
        assert!(e.is("T3_BIBA_VIOLATION"));
        assert!(admit_slot(SlotKind::BoundLiteral, Label::TOP).is_ok());
        assert!(admit_slot(SlotKind::AstStructural, Label::DIRECTIVE).is_ok());
    }

    #[test]
    fn no_write_down() {
        assert!(!Label::new(Conf::C4, Taint::T0).may_flow_to(Conf::C3));
        assert!(Label::new(Conf::C2, Taint::T3).may_flow_to(Conf::C2));
    }

    #[test]
    fn serde_names_match_schema() {
        let j = serde_json::to_string(&Label::new(Conf::C3, Taint::T3)).unwrap();
        assert_eq!(j, r#"{"c":"C3","t":"T3"}"#);
        assert_eq!(
            serde_json::to_string(&SlotKind::AstStructural).unwrap(),
            "\"AST_STRUCTURAL\""
        );
    }
}
