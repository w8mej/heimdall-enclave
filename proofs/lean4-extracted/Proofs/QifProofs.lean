import Extracted.EnclaveVerifiedCore

namespace EnclaveExtractedProofs

open Aeneas.Std Result
open enclave_verified_core
open enclave_verified_core.qif
open enclave_verified_core.label
open enclave_verified_core.profile

theorem qif_pool_cap_l3_c4 :
    pool_cap_mb ProfileLevel.L3 Conf.C4 = ok GLOBAL_POOL_C4_L3_CAP_MB := by
  rfl

theorem qif_pool_cap_bounded (prof : ProfileLevel) (conf : Conf) :
    ∃ cap, pool_cap_mb prof conf = ok cap ∧ 4000 ≤ cap.val ∧ cap.val ≤ 12000 := by
  cases prof <;> cases conf <;>
    refine ⟨_, rfl, ?_, ?_⟩ <;>
    simp [GLOBAL_POOL_CAP_MB, GLOBAL_POOL_C4_L3_CAP_MB]

theorem qif_admit_total (used_mb charge_mb cap_mb : I64) :
    ∃ r, admit_qif_charge used_mb charge_mb cap_mb = ok r := by
  simp only [admit_qif_charge]
  split_ifs
  · exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩
  · cases h : I64.checked_add used_mb charge_mb with
    | none =>
      simp only [Aeneas.Std.lift, bind_ok]
      exact ⟨_, rfl⟩
    | some total =>
      simp only [Aeneas.Std.lift, bind_ok]
      split_ifs <;> exact ⟨_, rfl⟩

theorem qif_admit_rejects_negative (used_mb charge_mb cap_mb : I64)
    (hneg : used_mb.val < 0 ∨ charge_mb.val < 0 ∨ cap_mb.val < 0) :
    admit_qif_charge used_mb charge_mb cap_mb =
      ok (core.result.Result.Err QifBudgetError.NegativeInput) := by
  simp only [admit_qif_charge]
  rcases hneg with hu | hc | hcap
  · have : used_mb < 0#i64 := hu
    simp [this]
  · by_cases hu : used_mb < 0#i64
    · simp [hu]
    · have : charge_mb < 0#i64 := hc
      simp [hu, this]
  · by_cases hu : used_mb < 0#i64
    · simp [hu]
    · by_cases hc : charge_mb < 0#i64
      · simp [hu, hc]
      · have : cap_mb < 0#i64 := hcap
        simp [hu, hc, this]

theorem qif_admit_ok_spec (used_mb charge_mb cap_mb total : I64)
    (h : admit_qif_charge used_mb charge_mb cap_mb = ok (core.result.Result.Ok total)) :
    0 ≤ used_mb.val ∧ 0 ≤ charge_mb.val ∧ 0 ≤ cap_mb.val ∧
    total.val = used_mb.val + charge_mb.val ∧ total.val ≤ cap_mb.val := by
  simp only [admit_qif_charge] at h
  split_ifs at h with hu hc hcap
  all_goals simp at h
  cases hadd : I64.checked_add used_mb charge_mb with
  | none =>
    simp [hadd, Aeneas.Std.lift, bind_ok] at h
  | some sum =>
    simp only [hadd, Aeneas.Std.lift, bind_ok] at h
    split_ifs at h with hle
    · have htotal : sum = total := by simpa using h
      subst htotal
      have hsum : sum.val = used_mb.val + charge_mb.val := by
        have hspec := I64.checked_add_bv_spec used_mb charge_mb
        unfold I64.checked_add at hadd
        rw [hadd] at hspec
        exact hspec.2.2.1
      have hle' : sum.val ≤ cap_mb.val := hle
      have hu' : 0 ≤ used_mb.val := by
        have : ¬ (used_mb.val < 0) := hu
        omega
      have hc' : 0 ≤ charge_mb.val := by
        have : ¬ (charge_mb.val < 0) := hc
        omega
      have hcap' : 0 ≤ cap_mb.val := by
        have : ¬ (cap_mb.val < 0) := hcap
        omega
      exact ⟨hu', hc', hcap', hsum, hle'⟩
    · simp at h

end EnclaveExtractedProofs
