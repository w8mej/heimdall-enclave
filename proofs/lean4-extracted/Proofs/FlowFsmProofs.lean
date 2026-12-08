import Extracted.EnclaveVerifiedCore

namespace EnclaveExtractedProofs

open Aeneas.Std Result
open enclave_verified_core
open enclave_verified_core.flow_fsm

theorem flow_gate_total (s : FlowGateCore) (e : FlowEvent) :
    ∃ r s', FlowGateCore.on_pure s e = ok (r, s') := by
  rcases s with ⟨st⟩
  cases st <;> cases e <;> exact ⟨_, _, rfl⟩

theorem flow_gate_ok_updates_state (s s' : FlowGateCore) (e : FlowEvent) (next : FlowState)
    (h : FlowGateCore.on_pure s e = ok (core.result.Result.Ok next, s')) :
    s'.state = next := by
  rcases s with ⟨st⟩
  cases st <;> cases e <;> simp only [FlowGateCore.on_pure] at h <;> simp at h
  all_goals (rcases h with ⟨rfl, rfl⟩; rfl)

theorem flow_gate_err_fails_closed (s s' : FlowGateCore) (e : FlowEvent) (inv : InvalidTransition)
    (h : FlowGateCore.on_pure s e = ok (core.result.Result.Err inv, s')) :
    s'.state = FlowState.QuarantineAbort ∧ inv.from = s.state ∧ inv.event = e := by
  rcases s with ⟨st⟩
  cases st <;> cases e <;> simp only [FlowGateCore.on_pure] at h <;> simp at h
  all_goals (rcases h with ⟨rfl, rfl⟩; exact ⟨rfl, rfl, rfl⟩)

theorem flow_gate_quarantine_absorbing (e : FlowEvent) :
    FlowGateCore.on_pure ⟨FlowState.QuarantineAbort⟩ e =
      ok (core.result.Result.Err ⟨FlowState.QuarantineAbort, e⟩, ⟨FlowState.QuarantineAbort⟩) := by
  cases e <;> rfl

theorem flow_gate_l3_yank_reattest_failed :
    FlowGateCore.on_pure ⟨FlowState.L3HeapVmProtNone⟩ FlowEvent.ReattestFailed =
      ok (core.result.Result.Ok FlowState.SterileWiped, ⟨FlowState.SterileWiped⟩) := by
  rfl

theorem flow_gate_sleep_or_lock_wipes_exec :
    FlowGateCore.on_pure ⟨FlowState.CapabilityExec⟩ FlowEvent.SleepOrLock =
      ok (core.result.Result.Ok FlowState.SterileWiped, ⟨FlowState.SterileWiped⟩) := by
  rfl

theorem flow_gate_sleep_or_lock_wipes_sealed :
    FlowGateCore.on_pure ⟨FlowState.OpaqueHandleSealed⟩ FlowEvent.SleepOrLock =
      ok (core.result.Result.Ok FlowState.SterileWiped, ⟨FlowState.SterileWiped⟩) := by
  rfl

end EnclaveExtractedProofs
