import Lean
import Formal.Invariants

/-
  Kernel-enforced axiom & `sorry` audit for all theorems in `Blacksmith.PQVault`.

  Running `lake env lean Formal/AxiomAudit.lean`:
  1. Prints `#print axioms` for every exported theorem (preserving CI output format).
  2. Runs a `Lean.collectAxioms` metaprogram across *every* theorem in the
     `Blacksmith.PQVault` namespace and exits non-zero if any theorem uses
     `sorryAx`, `Lean.ofReduceBool`, or any custom axiom outside
     `{propext, Classical.choice, Quot.sound}`, or if 0 theorems are found.
-/

open Blacksmith.PQVault

#print axioms validateHeader_ok
#print axioms validateHeader_seq_ne
#print axioms validateHeader_epoch_ne
#print axioms sumLegs_pos_of_valid
#print axioms mkVault_wellFormed
#print axioms vault_reachable_witness
#print axioms step_preserves_wellFormed
#print axioms reachable_wellFormed
#print axioms keys_always_nonzero_and_distinct
#print axioms pending_recovery_consistent
#print axioms step_immutables_unchanged
#print axioms reachable_immutables_unchanged
#print axioms step_reentrant_rejected
#print axioms pay_requires_daily_authorization_and_domain
#print axioms only_pay_decreases_balance
#print axioms pay_blocked_during_recovery
#print axioms voidOp_blocked_during_recovery
#print axioms rotate_blocked_during_recovery
#print axioms startRecovery_blocked_during_recovery
#print axioms no_balance_decrease_during_recovery
#print axioms rotate_requires_dual_keys_and_domain
#print axioms startRecovery_requires_recovery_key_and_possessions
#print axioms cancelRecovery_requires_recovery_key
#print axioms receive_balance_exact
#print axioms pay_balance_exact
#print axioms step_balance_equation
#print axioms trace_balance_conservation
#print axioms step_counters_monotone
#print axioms reachable_counters_monotone
#print axioms pay_counter_exhausted
#print axioms rotate_counter_exhausted
#print axioms voidOp_spec
#print axioms finalizeRecovery_spec
#print axioms expireRecovery_spec
#print axioms pay_replay_fails
#print axioms voidOp_replay_fails
#print axioms voidOp_invalidates_pay_at_same_seq
#print axioms rotate_replay_fails
#print axioms startRecovery_replay_fails
#print axioms cancelRecovery_replay_fails
#print axioms epoch_bump_invalidates_prior_pay
#print axioms epoch_bump_invalidates_prior_voidOp
#print axioms epoch_bump_invalidates_prior_rotate
#print axioms epoch_bump_invalidates_prior_startRecovery
#print axioms finalizeRecovery_iff_window
#print axioms finalizeRecovery_fails_before_48h
#print axioms finalizeRecovery_succeeds_at_48h
#print axioms finalizeRecovery_succeeds_at_window_last_second
#print axioms finalizeRecovery_fails_at_expiry
#print axioms cancelRecovery_fails_at_or_after_expiry
#print axioms expireRecovery_fails_before_expiry
#print axioms expireRecovery_succeeds_at_expiry
#print axioms cancelRecovery_fails_when_inactive
#print axioms finalizeRecovery_fails_when_inactive
#print axioms expireRecovery_fails_when_inactive
#print axioms finalizeRecovery_wrong_pid
#print axioms expireRecovery_wrong_pid
#print axioms cancelRecovery_clears_pending_and_blocks_finalize
#print axioms finalizeRecovery_atomic_rotation
#print axioms mkFactory_rejects_invalid_config
#print axioms mkFactory_ok
#print axioms factory_rejects_invalid_keys
#print axioms factory_deploys_on_none
#print axioms factory_idempotent_on_matching_deployment
#print axioms factory_fails_closed_on_mismatched_code
#print axioms factory_fails_closed_on_non_vault_code

open Lean in
run_cmd do
  let env ← getEnv
  let allowed : Std.HashSet Name :=
    Std.HashSet.ofList [``propext, ``Classical.choice, ``Quot.sound]
  let mut count : Nat := 0
  let mut violations : Array String := #[]
  for (name, cinfo) in env.constants.fold (init := #[]) (fun acc n c => acc.push (n, c)) do
    if name.getRoot == `Blacksmith then
      match cinfo with
      | .thmInfo _ =>
        count := count + 1
        let axioms ← Lean.collectAxioms name
        for ax in axioms do
          if !allowed.contains ax then
            violations := violations.push s!"{name} depends on disallowed axiom {ax}"
      | _ => pure ()
  if count == 0 then
    throwError "AxiomAudit vacuity failure: 0 theorems found in Blacksmith namespace"
  if !violations.isEmpty then
    throwError s!"AxiomAudit failed:\n{"\n".intercalate violations.toList}"
  logInfo m!"AxiomAudit kernel gate passed: {count} theorems verified (0 sorryAx, 0 custom axioms)."
