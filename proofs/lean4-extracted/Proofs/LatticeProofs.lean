import Extracted.EnclaveVerifiedCore

namespace EnclaveExtractedProofs

open Aeneas.Std Result
open enclave_verified_core
open enclave_verified_core.label

private def confRank : Conf → Nat
  | .C1 => 1 | .C2 => 2 | .C3 => 3 | .C4 => 4

private def taintRank : Taint → Nat
  | .T0 => 0 | .T1 => 1 | .T2 => 2 | .T3 => 3

private theorem conf_leq_eq (a b : Conf) :
    Conf.leq a b = ok (decide (confRank a ≤ confRank b)) := by
  cases a <;> cases b <;> simp [Conf.leq, Conf.rank, confRank]

private theorem taint_leq_eq (a b : Taint) :
    Taint.leq a b = ok (decide (taintRank a ≤ taintRank b)) := by
  cases a <;> cases b <;> simp [Taint.leq, Taint.rank, taintRank]

private def confJoin (a b : Conf) : Conf :=
  if confRank a ≥ confRank b then a else b

private def taintJoin (a b : Taint) : Taint :=
  if taintRank a ≥ taintRank b then a else b

private theorem conf_join_eq (a b : Conf) :
    Conf.join a b = ok (confJoin a b) := by
  cases a <;> cases b <;> simp [Conf.join, Conf.rank, confJoin, confRank]

private theorem taint_join_eq (a b : Taint) :
    Taint.join a b = ok (taintJoin a b) := by
  cases a <;> cases b <;> simp [Taint.join, Taint.rank, taintJoin, taintRank]

private theorem conf_join_assoc (a b c : Conf) :
    confJoin (confJoin a b) c = confJoin a (confJoin b c) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem taint_join_assoc (a b c : Taint) :
    taintJoin (taintJoin a b) c = taintJoin a (taintJoin b c) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem label_join_eq (a b : Label) :
    Label.join a b = ok ⟨confJoin a.c b.c, taintJoin a.t b.t⟩ := by
  rcases a with ⟨ca, ta⟩
  rcases b with ⟨cb, tb⟩
  simp [Label.join, conf_join_eq, taint_join_eq]

private theorem conf_join_comm (a b : Conf) :
    Conf.join a b = Conf.join b a := by
  simp only [conf_join_eq]
  cases a <;> cases b <;> rfl

private theorem taint_join_comm (a b : Taint) :
    Taint.join a b = Taint.join b a := by
  simp only [taint_join_eq]
  cases a <;> cases b <;> rfl

private theorem label_leq_eq (a b : Label) :
    Label.leq a b = ok (decide (confRank a.c ≤ confRank b.c) && decide (taintRank a.t ≤ taintRank b.t)) := by
  rcases a with ⟨ca, ta⟩
  rcases b with ⟨cb, tb⟩
  simp only [Label.leq, conf_leq_eq, taint_leq_eq]
  cases decide (confRank ca ≤ confRank cb) <;> simp

private theorem label_may_flow_to_eq (a : Label) (s : Conf) :
    Label.may_flow_to a s = ok (decide (confRank a.c ≤ confRank s)) := by
  rcases a with ⟨ca, ta⟩
  simp [Label.may_flow_to, conf_leq_eq]

theorem label_leq_refl (a : Label) :
    Label.leq a a = ok true := by
  rw [label_leq_eq]
  simp

theorem label_leq_antisymm (a b : Label)
    (hab : Label.leq a b = ok true) (hba : Label.leq b a = ok true) :
    a = b := by
  rw [label_leq_eq] at hab hba
  rcases a with ⟨ca, ta⟩
  rcases b with ⟨cb, tb⟩
  cases ca <;> cases cb <;> cases ta <;> cases tb <;> simp_all [confRank, taintRank]

theorem label_leq_trans (a b c : Label)
    (hab : Label.leq a b = ok true) (hbc : Label.leq b c = ok true) :
    Label.leq a c = ok true := by
  rw [label_leq_eq] at hab hbc ⊢
  have hab' : (decide (confRank a.c ≤ confRank b.c) && decide (taintRank a.t ≤ taintRank b.t)) = true := by
    simpa using hab
  have hbc' : (decide (confRank b.c ≤ confRank c.c) && decide (taintRank b.t ≤ taintRank c.t)) = true := by
    simpa using hbc
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hab' hbc'
  have hc : confRank a.c ≤ confRank c.c := Nat.le_trans hab'.1 hbc'.1
  have ht : taintRank a.t ≤ taintRank c.t := Nat.le_trans hab'.2 hbc'.2
  simp [hc, ht]

theorem label_join_comm (a b : Label) :
    Label.join a b = Label.join b a := by
  rcases a with ⟨ca, ta⟩
  rcases b with ⟨cb, tb⟩
  simp only [Label.join, conf_join_comm, taint_join_comm]

theorem label_join_idem (a : Label) :
    Label.join a a = ok a := by
  rcases a with ⟨ca, ta⟩
  simp [Label.join, conf_join_eq, taint_join_eq, confJoin, taintJoin]

theorem label_join_assoc (a b c : Label) :
    (do let ab ← Label.join a b; Label.join ab c) =
    (do let bc ← Label.join b c; Label.join a bc) := by
  rw [label_join_eq, label_join_eq (b := c)]
  simp [bind_tc_ok, label_join_eq, conf_join_assoc, taint_join_assoc]

theorem biba_rejects_t3_in_ast_slot (c : Conf) :
    SlotKind.admit_pure SlotKind.AstStructural ⟨c, Taint.T3⟩ =
      ok (core.result.Result.Err ()) := by
  simp [SlotKind.admit_pure, Taint.rank]

theorem biba_allows_bound_literal (l : Label) :
    SlotKind.admit_pure SlotKind.BoundLiteral l =
      ok (core.result.Result.Ok ()) := by
  rfl

theorem bell_lapadula_no_write_down (a b : Label) (s : Conf)
    (hab : Label.leq a b = ok true) (hbs : Label.may_flow_to b s = ok true) :
    Label.may_flow_to a s = ok true := by
  rw [label_leq_eq] at hab
  rw [label_may_flow_to_eq] at hbs ⊢
  have hab' : (decide (confRank a.c ≤ confRank b.c) && decide (taintRank a.t ≤ taintRank b.t)) = true := by
    simpa using hab
  have hbs' : decide (confRank b.c ≤ confRank s) = true := by
    simpa using hbs
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hab'
  simp only [decide_eq_true_eq] at hbs'
  have h : confRank a.c ≤ confRank s := Nat.le_trans hab'.1 hbs'
  simp [h]

end EnclaveExtractedProofs
