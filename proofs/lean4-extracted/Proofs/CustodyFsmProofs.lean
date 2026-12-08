import Extracted.EnclaveVerifiedCore

namespace EnclaveExtractedProofs

open Aeneas.Std Result
open enclave_verified_core
open enclave_verified_core.custody_fsm
open enclave_verified_core.profile

theorem custody_total (s : CustodyLifecycleCore) (e : CustodyEvent) :
    ∃ r s', CustodyLifecycleCore.on_pure s e = ok (r, s') := by
  rcases s with ⟨p, st⟩
  cases st <;> cases e <;> cases p <;> exact ⟨_, _, rfl⟩

theorem custody_preserves_profile (s s' : CustodyLifecycleCore) (e : CustodyEvent)
    (r : core.result.Result CustodyState InvalidCustodyTransition)
    (h : CustodyLifecycleCore.on_pure s e = ok (r, s')) :
    s'.profile = s.profile := by
  rcases s with ⟨p, st⟩
  cases st <;> cases e <;> cases p <;> simp only [CustodyLifecycleCore.on_pure] at h <;> simp at h
  all_goals (rcases h with ⟨rfl, rfl⟩; rfl)

theorem custody_ok_updates_state (s s' : CustodyLifecycleCore) (e : CustodyEvent) (next : CustodyState)
    (h : CustodyLifecycleCore.on_pure s e = ok (core.result.Result.Ok next, s')) :
    s'.state = next := by
  rcases s with ⟨p, st⟩
  cases st <;> cases e <;> cases p <;> simp only [CustodyLifecycleCore.on_pure] at h <;> simp at h
  all_goals (rcases h with ⟨rfl, rfl⟩; rfl)

theorem custody_err_preserves_state (s s' : CustodyLifecycleCore) (e : CustodyEvent)
    (inv : InvalidCustodyTransition)
    (h : CustodyLifecycleCore.on_pure s e = ok (core.result.Result.Err inv, s')) :
    s'.state = s.state ∧ inv.from = s.state ∧ inv.event = e ∧ inv.profile = s.profile := by
  rcases s with ⟨p, st⟩
  cases st <;> cases e <;> cases p <;> simp only [CustodyLifecycleCore.on_pure] at h <;> simp at h
  all_goals (rcases h with ⟨rfl, rfl⟩; exact ⟨rfl, rfl, rfl, rfl⟩)

theorem custody_l3_yank_freezes_without_detok :
    CustodyLifecycleCore.on_pure ⟨ProfileLevel.L3, CustodyState.L3DualCustodyActive⟩ CustodyEvent.UsbYank =
      ok (core.result.Result.Ok CustodyState.L3VmProtNoneFreeze,
          ⟨ProfileLevel.L3, CustodyState.L3VmProtNoneFreeze⟩) ∧
    CustodyLifecycleCore.detok_key_resident ⟨ProfileLevel.L3, CustodyState.L3VmProtNoneFreeze⟩ = ok false := by
  exact ⟨rfl, rfl⟩

theorem custody_l3_yank_reattest_ok_rejected :
    CustodyLifecycleCore.on_pure ⟨ProfileLevel.L3, CustodyState.L3VmProtNoneFreeze⟩ CustodyEvent.ReattestOk =
      ok (core.result.Result.Err ⟨CustodyState.L3VmProtNoneFreeze, CustodyEvent.ReattestOk, ProfileLevel.L3⟩,
          ⟨ProfileLevel.L3, CustodyState.L3VmProtNoneFreeze⟩) := by
  rfl

theorem custody_l2_sleep_closes_a3_window (p : ProfileLevel) :
    CustodyLifecycleCore.on_pure ⟨p, CustodyState.L2A3DetokWindow⟩ CustodyEvent.SleepOrLock =
      ok (core.result.Result.Ok CustodyState.L2TokenizeOnlyAirplane,
          ⟨p, CustodyState.L2TokenizeOnlyAirplane⟩) ∧
    CustodyLifecycleCore.detok_key_resident ⟨p, CustodyState.L2TokenizeOnlyAirplane⟩ = ok false := by
  cases p <;> exact ⟨rfl, rfl⟩

theorem custody_l2_sleep_closes_a4_window (p : ProfileLevel) :
    CustodyLifecycleCore.on_pure ⟨p, CustodyState.L2A4BulkWindow⟩ CustodyEvent.SleepOrLock =
      ok (core.result.Result.Ok CustodyState.L2TokenizeOnlyAirplane,
          ⟨p, CustodyState.L2TokenizeOnlyAirplane⟩) ∧
    CustodyLifecycleCore.detok_key_resident ⟨p, CustodyState.L2TokenizeOnlyAirplane⟩ = ok false := by
  cases p <;> exact ⟨rfl, rfl⟩

end EnclaveExtractedProofs
