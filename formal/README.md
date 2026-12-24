# Blacksmith PQVault — Lean 4 Formal Verification

Machine-checked Lean 4 (`v4.36.0`, zero external dependencies) formal specification and security proof suite for `contracts-pq/src/PQVault.sol` and `contracts-pq/src/PQVaultFactory.sol` (protocol `BKVLT001` / `BKVPK001`).

- **0 `sorry`s**
- **0 custom axioms** (every theorem depends only on Lean's standard axioms `propext`, `Classical.choice`, `Quot.sound`, or none; enforced by a `Lean.collectAxioms` kernel gate in `Formal/AxiomAudit.lean`)
- **0 warnings** (`-DwarningAsError=true` in `lakefile.toml`)
- **66 machine-checked exported theorems** covering state invariants, non-vacuity reachability witness, authorization, possession proofs, domain separation, balance conservation, sequence/epoch monotonicity, counter exhaustion, replay immunity, exact recovery timelock boundaries, cancellation/finalization atomicity, and factory fail-closed semantics.

## Verify Locally

```bash
cd formal && lake build
```

Run the kernel-enforced `#print axioms` + `Lean.collectAxioms` audit across all 66 exported theorems:

```bash
cd formal && lake env lean Formal/AxiomAudit.lean
```

## Layout

| File | Purpose |
| --- | --- |
| `lean-toolchain` | Pinned Lean 4 toolchain (`leanprover/lean4:v4.36.0`) |
| `lakefile.toml` | Lake build configuration for the `Formal` library |
| `Formal/PQVault.lean` | Abstract state, error, header validation, transition, multi-step reachability, and factory model |
| `Formal/Invariants.lean` | Machine-checked security and correctness theorems (0 `sorry`s, 0 custom axioms) |
| `Formal/AxiomAudit.lean` | `#print axioms` audit for every exported theorem |
| `Formal.lean` | Root library entrypoint |

## Correspondence Table (`PQVault.sol` & `PQVaultFactory.sol` → Lean 4)

| Solidity Source | Lean Definition / Theorem | Property Proved |
| --- | --- | --- |
| `PQVault.sol:12-46` (constants) | `Formal/PQVault.lean` (`MAGIC_OP`, `OP_*`, `ROLE_*`, `MASK_*`, `RECOVERY_DELAY = 172800`, `RECOVERY_FINALIZE_WINDOW = 604800`, ...) | Exact wire constants and Locked Decision D6 timing bounds |
| `PQVault.sol:48-86` (storage & errors) | `VaultState`, `PendingRecovery`, `VaultError` | Logical state fields and all 15 custom error names, omitting error arguments |
| `PQVault.sol:140-145` (`nonReentrant`) | `step_reentrant_rejected` | Any modeled state-changing action except `receive` when `_locked ≠ 1` reverts with `ReentrantCall` |
| `PQVault.sol:147-176` (`constructor`) | `mkVault`, `mkVault_wellFormed` | Constructor establishes `WellFormedVault` (non-zero verifier/profile/keys, distinct keys, unlocked, empty pending) |
| `PQVault.sol:178-180` (`receive`) | `receive`, `receive_balance_exact` | Vault ETH balance increases by exact `msg.value` |
| `PQVault.sol:182-188` (`verifier`, `profileId`) | `step_immutables_unchanged`, `reachable_immutables_unchanged` | `selfAddr`, `verifier`, and `profileId` never change across any execution trace |
| `PQVault.sol:211-251` (`pay`) | `pay`, `pay_requires_daily_authorization_and_domain`, `only_pay_decreases_balance`, `pay_balance_exact`, `pay_blocked_during_recovery` | Only `pay` can decrease the modeled balance; requires `!pending.active`, valid `BKVLT001` header (`OP_PAY`, `chainId`, `vault`, `profileId`, `epoch`, `ordinarySeq`, 1h window), valid `dailyPk` SLH-DSA signature, and `sumLegs ≤ balance`; deducts exact `sumLegs` and increments `ordinarySeq` |
| `PQVault.sol:254-267` (`voidOp`) | `voidOp`, `voidOp_spec`, `voidOp_blocked_during_recovery`, `voidOp_invalidates_pay_at_same_seq` | Consumes `ordinarySeq` without moving ETH under `dailyPk` signature; permanently invalidates any `pay` signed for that sequence |
| `PQVault.sol:272-345` (`rotate`) | `rotate`, `rotate_requires_dual_keys_and_domain`, `rotate_blocked_during_recovery` | Requires both current `dailyPk` and `recoveryPk` signatures plus `BKVPK001` possession proofs; atomically rotates keys and increments `controlSeq` and `epoch` |
| `PQVault.sol:349-414` (`startRecovery`) | `startRecovery`, `startRecovery_requires_recovery_key_and_possessions`, `startRecovery_blocked_during_recovery` | Requires current `recoveryPk` signature + fresh non-zero distinct replacement keys with `BKVPK001` role-separated possession proofs; increments `recoverySeq` and `epoch`; activates pending recovery with `[start + 48h, start + 48h + 7d)` |
| `PQVault.sol:417-439` (`cancelRecovery`) | `cancelRecovery`, `cancelRecovery_requires_recovery_key`, `cancelRecovery_clears_pending_and_blocks_finalize` | Recovery-key-only cancellation (daily key has no veto) bound to `pendingId`, `epoch`, and `startSeq`; clears `_pending`, retains keys, increments `epoch`, and leaves no active request to finalize |
| `PQVault.sol:443-466` (`finalizeRecovery`) | `finalizeRecovery`, `finalizeRecovery_spec`, `finalizeRecovery_iff_window`, `finalizeRecovery_fails_before_48h`, `finalizeRecovery_succeeds_at_48h`, `finalizeRecovery_succeeds_at_window_last_second`, `finalizeRecovery_fails_at_expiry`, `finalizeRecovery_atomic_rotation` | For a well-formed state with an active request, matching ID and room to increment the epoch, succeeds iff `start + 48h ≤ now < start + 48h + 7d` (exact boundary proofs at `-1s`, `48h`, `48h+7d-1s`, `48h+7d`); atomically rotates `dailyPk` and `recoveryPk`, clears `_pending`, increments `epoch`, and leaves no active request to finalize |
| `PQVault.sol:470-484` (`expireRecovery`) | `expireRecovery`, `expireRecovery_spec`, `expireRecovery_fails_before_expiry`, `expireRecovery_succeeds_at_expiry` | Reverts before `start + 48h + 7d`; at or after expiry clears `_pending`, retains existing keys, and increments `epoch` |
| `PQVault.sol:486-542` (`_validateHeader`) | `validateHeader`, `validateHeader_ok`, `validateHeader_seq_ne`, `validateHeader_epoch_ne` | Domain separation over magic, `opKind`, `chainId`, `vault`, `profileId`, `keyEpoch`, `seq`, and `[validFrom, validUntil)` window |
| Multi-step invariants (`PQVaultInvariant.t.sol`) | `step_preserves_wellFormed`, `reachable_wellFormed`, `keys_always_nonzero_and_distinct`, `pending_recovery_consistent`, `step_balance_equation`, `trace_balance_conservation` | Inductive preservation across arbitrary reachable traces: keys always non-zero & distinct, pending state consistent, `balance + totalPaid = initialBalance + totalDeposited` |
| Monotonicity & replay immunity | `step_counters_monotone`, `reachable_counters_monotone`, `pay_replay_fails`, `voidOp_replay_fails`, `rotate_replay_fails`, `startRecovery_replay_fails`, `cancelRecovery_replay_fails`, `epoch_bump_invalidates_prior_pay` | All four counters (`epoch`, `ordinarySeq`, `controlSeq`, `recoverySeq`) are non-decreasing; no previously accepted signed operation can ever replay in any future reachable state |
| `PQVaultFactory.sol:50-88` (`createVault`) | `mkFactory`, `createVault`, `factory_rejects_invalid_keys`, `factory_idempotent_on_matching_deployment`, `factory_fails_closed_on_mismatched_code`, `factory_fails_closed_on_non_vault_code` | Rejects zero/equal keys; idempotent only when existing code matches pinned `VERIFIER` and `PROFILE_ID`; fails closed with `UnexpectedExistingCode` otherwise |

## Trust Boundaries & Abstractions

- **Cryptography (`CryptoModel`):** `ISLHDSAVerifier.verify` is modeled as an abstract pure boolean oracle over `(pk, rawOp, sig)` and possession domain `BKVPK001 || role || rawOp`. `contracts-pq/test/SLHDSAVerifier.t.sol` and `pq-protocol/vectors/` test concrete examples. They cannot establish unforgeability or general precompile equivalence.
- **Arithmetic & Wire Decoding:** `OpHeader` and `PayLeg` represent the decoded fields of the canonical `BKVLT001` byte layout; the raw bytes and fields are separate model inputs. Their correspondence is assumed. Examples of assembly byte-offset decoding are tested by `contracts-pq/test/PQVault.t.sol` and `pq-protocol/test/codec.test.mjs`.

- **Payments.** `PQVault.sol:237-251` consumes the sequence before calling recipients. The model represents the committed result of the whole call. It abstracts per-leg gas checks and transfer success into one gas value and one boolean. The exact balance equation assumes no incoming ETH during the call. Nested deposits, forced ETH, event order and callback observations are outside this model.
- **Factory.** The model takes the predicted address and the kind of existing code as inputs. Deployment success in the empty case is assumed. The proofs do not derive the CREATE2 address or compare runtime bytecode.
