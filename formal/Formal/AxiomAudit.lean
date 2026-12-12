import Formal.Invariants

/-
  Axiom & `sorry` audit for all exported theorems in `Blacksmith.PQVault`.
  Running `lake env lean Formal/AxiomAudit.lean` prints the exact axioms
  each theorem depends on. Only standard Lean axioms (`propext`,
  `Classical.choice`, `Quot.sound`) — or none — are permitted; `sorryAx`
  must never appear.
-/

open Blacksmith.PQVault

#print axioms mkVault_wellFormed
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
#print axioms rotate_requires_dual_keys_and_domain
#print axioms startRecovery_requires_recovery_key_and_possessions
#print axioms cancelRecovery_requires_recovery_key
#print axioms receive_balance_exact
#print axioms pay_balance_exact
#print axioms step_balance_equation
#print axioms trace_balance_conservation
#print axioms step_counters_monotone
#print axioms reachable_counters_monotone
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
#print axioms finalizeRecovery_iff_window
#print axioms finalizeRecovery_fails_before_48h
#print axioms finalizeRecovery_succeeds_at_48h
#print axioms finalizeRecovery_succeeds_at_window_last_second
#print axioms finalizeRecovery_fails_at_expiry
#print axioms expireRecovery_fails_before_expiry
#print axioms expireRecovery_succeeds_at_expiry
#print axioms cancelRecovery_clears_pending_and_blocks_finalize
#print axioms finalizeRecovery_atomic_rotation
#print axioms factory_rejects_invalid_keys
#print axioms factory_idempotent_on_matching_deployment
#print axioms factory_fails_closed_on_mismatched_code
#print axioms factory_fails_closed_on_non_vault_code
