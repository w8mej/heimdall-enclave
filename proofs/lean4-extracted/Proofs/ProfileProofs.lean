import Proofs.Prelude

namespace EnclaveExtractedProofs

open Aeneas.Std Result WP
open enclave_verified_core
open enclave_verified_core.profile

theorem profile_leq_refl (a : ProfileLevel) :
    ProfileLevel.leq a a = ok true := by
  rw [profile_leq_eq]
  simp

theorem profile_leq_antisymm (a b : ProfileLevel)
    (hab : ProfileLevel.leq a b = ok true) (hba : ProfileLevel.leq b a = ok true) :
    a = b := by
  rw [profile_leq_eq] at hab hba
  cases a <;> cases b <;> simp_all [profileRank]

theorem profile_leq_trans (a b c : ProfileLevel)
    (hab : ProfileLevel.leq a b = ok true) (hbc : ProfileLevel.leq b c = ok true) :
    ProfileLevel.leq a c = ok true := by
  rw [profile_leq_eq] at hab hbc ⊢
  have hab' : profileRank a ≤ profileRank b := by simpa using hab
  have hbc' : profileRank b ≤ profileRank c := by simpa using hbc
  simp [Nat.le_trans hab' hbc']

theorem profile_max_ge_left (a b : ProfileLevel) :
    ∃ m, ProfileLevel.max_level a b = ok m ∧ ProfileLevel.leq a m = ok true := by
  refine ⟨profileMax a b, profile_max_eq a b, ?_⟩
  rw [profile_leq_eq]
  simp [profile_rank_le_max_left]

theorem profile_max_ge_right (a b : ProfileLevel) :
    ∃ m, ProfileLevel.max_level a b = ok m ∧ ProfileLevel.leq b m = ok true := by
  refine ⟨profileMax a b, profile_max_eq a b, ?_⟩
  rw [profile_leq_eq]
  simp [profile_rank_le_max_right]

private theorem effective_loop_spec
    (hints : Slice ProfileLevel) (acc0 : ProfileLevel) :
    WP.spec (ProfileLevel.effective_loop hints acc0 0#usize) fun res =>
      profileRank acc0 ≤ profileRank res ∧
      ∀ j : Nat, (hj : j < hints.length) → profileRank hints[j] ≤ profileRank res := by
  rw [ProfileLevel.effective_loop]
  apply loop.spec_decr_nat
    (measure := fun (_acc, idx) => hints.length - idx.val)
    (inv := fun (acc, idx) =>
      idx.val ≤ hints.length ∧
      profileRank acc0 ≤ profileRank acc ∧
      ∀ j : Nat, j < idx.val → (hj : j < hints.length) → profileRank hints[j] ≤ profileRank acc)
  · intro ⟨acc1, i1⟩ ⟨hi_le, hacc_ge, hprev⟩
    unfold ProfileLevel.effective_loop.body
    by_cases hlt : i1.val < hints.length
    · have hlt_u : i1 < Slice.len hints := hlt
      simp only [hlt_u, ↓reduceIte]
      have hidx : Slice.index_usize hints i1 = ok (hints.val[i1.val]) := by
        simp [Slice.index_usize, hlt]; rfl
      rw [hidx, bind_ok, profile_max_eq, bind_ok]
      apply WP.spec_bind (Usize.add_bv_spec (x := i1) (y := 1#usize) (by scalar_tac))
      intro i2 ⟨hi2_val, _⟩
      have hi2_nat : i2.val = i1.val + 1 := by simpa using hi2_val
      simp only [spec_ok, hi2_nat]
      refine ⟨⟨by omega, Nat.le_trans hacc_ge (profile_rank_le_max_left _ _), ?_⟩, by omega⟩
      intro j hj hjl
      rcases Nat.lt_or_eq_of_le (Nat.lt_succ_iff.mp hj) with hjlt | rfl
      · exact Nat.le_trans (hprev j hjlt hjl) (profile_rank_le_max_left _ _)
      · exact profile_rank_le_max_right _ _
    · have hlt_u : ¬ (i1 < Slice.len hints) := hlt
      simp only [hlt_u, ↓reduceIte, spec_ok]
      refine ⟨hacc_ge, ?_⟩
      intro j hj
      exact hprev j (by omega) hj
  · exact ⟨by simp, Nat.le_refl _, fun j hj => by simp at hj⟩

theorem profile_effective_never_downgrades
    (workstation tuf_manifest : ProfileLevel) (hints : Slice ProfileLevel) :
    WP.spec (ProfileLevel.effective workstation tuf_manifest hints) fun res =>
      profileRank workstation ≤ profileRank res ∧
      profileRank tuf_manifest ≤ profileRank res ∧
      ∀ j : Nat, (hj : j < hints.length) → profileRank hints[j] ≤ profileRank res := by
  unfold ProfileLevel.effective
  rw [profile_max_eq, bind_ok]
  have hloop := effective_loop_spec hints (profileMax workstation tuf_manifest)
  exact spec_mono hloop fun res ⟨hacc, hhints⟩ =>
    ⟨Nat.le_trans (profile_rank_le_max_left workstation tuf_manifest) hacc,
     Nat.le_trans (profile_rank_le_max_right workstation tuf_manifest) hacc,
     hhints⟩

end EnclaveExtractedProofs
