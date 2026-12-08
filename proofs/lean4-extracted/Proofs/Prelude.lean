import Extracted.EnclaveVerifiedCore

namespace EnclaveExtractedProofs

open Aeneas.Std Result
open enclave_verified_core

def profileRank : profile.ProfileLevel → Nat
  | .L1 => 1
  | .L2 => 2
  | .L3 => 3

def profileMax (a b : profile.ProfileLevel) : profile.ProfileLevel :=
  if profileRank a ≥ profileRank b then a else b

theorem profile_max_eq (a b : profile.ProfileLevel) :
    profile.ProfileLevel.max_level a b = ok (profileMax a b) := by
  cases a <;> cases b <;> simp [profile.ProfileLevel.max_level, profile.ProfileLevel.number, profileMax, profileRank]

theorem profile_leq_eq (a b : profile.ProfileLevel) :
    profile.ProfileLevel.leq a b = ok (decide (profileRank a ≤ profileRank b)) := by
  cases a <;> cases b <;> simp [profile.ProfileLevel.leq, profile.ProfileLevel.number, profileRank]

theorem profile_rank_le_max_left (a b : profile.ProfileLevel) :
    profileRank a ≤ profileRank (profileMax a b) := by
  cases a <;> cases b <;> decide

theorem profile_rank_le_max_right (a b : profile.ProfileLevel) :
    profileRank b ≤ profileRank (profileMax a b) := by
  cases a <;> cases b <;> decide

end EnclaveExtractedProofs
