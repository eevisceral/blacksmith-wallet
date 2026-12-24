---
name: verify-pq-vault
description: "Run and maintain the machine-checked Lean 4 formal verification suite for PQVault (`contracts-pq/src/PQVault.sol`) and PQVaultFactory (`contracts-pq/src/PQVaultFactory.sol`). Use whenever touching PQVault/PQVaultFactory contracts, BKVLT001/BKVPK001 protocol constants, or `formal/Formal/*.lean` proofs."
sync_commit: 9fb270be0f74a168955b15e14c9521732e30766e
toolchain: leanprover/lean4:v4.36.0
---

# Verify PQVault (Lean 4 Formal Verification)

Machine-checked Lean 4 proof suite covering the state machine, authorization, replay immunity, balance conservation, recovery timelock, and factory safety of `PQVault.sol` and `PQVaultFactory.sol` (protocol `BKVLT001` / `BKVPK001`).

- **Pinned Lean toolchain:** `leanprover/lean4:v4.36.0` (recorded in `formal/lean-toolchain`, zero external dependencies)
- **Verified `sync_commit`:** `9fb270be0f74a168955b15e14c9521732e30766e`
- **Warning & axiom policy:** `-DwarningAsError=true` in `formal/lakefile.toml`; `0` `sorry`s, `0` custom axioms, enforced by a `Lean.collectAxioms` kernel gate in `formal/Formal/AxiomAudit.lean` (66 exported theorems; 292 total `Blacksmith` namespace theorems audited).

## Reproducible Verification Command

If `elan` / `lake` is not installed yet:

```bash
curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
export PATH="$HOME/.elan/bin:$PATH"
```

Run the full build and kernel axiom audit from the repository root:

```bash
cd formal && lake build && lake env lean Formal/AxiomAudit.lean
```

For a clean from-scratch verification:

```bash
cd formal && lake clean && lake build && lake env lean Formal/AxiomAudit.lean
```

**Expected passing result:**
- `lake build` exits `0` with `0` warnings and `0` errors.
- `lake env lean Formal/AxiomAudit.lean` exits `0` and ends with `AxiomAudit kernel gate passed: <N> theorems verified (0 sorryAx, 0 custom axioms).`
- Any `sorry`, `native_decide` (`Lean.ofReduceBool`), custom `axiom`, or compiler warning causes a non-zero exit code.

---

## Verified Properties & User Harms Prevented

The following claims apply to the Lean model under the assumptions below. Some theorems concern one step and others quantify over reachable traces.

1. **No unauthorized ETH drain & exact balance conservation**
   - *Property:* Only `pay` can decrease vault ETH balance, and only when the daily PQ key signs a valid `BKVLT001` header (`OP_PAY`, matching `chainId`, `vault`, `profileId`, `epoch`, `ordinarySeq`, and 1-hour validity window), with 1..8 valid non-zero non-self payment legs, sufficient balance, sufficient recipient gas headroom (`42,077`), and successful transfers. Across any sequence of deposits and payments, `balance + totalPaid = initialBalance + totalDeposited`.
   - *User harm prevented:* A modeled payment without daily-key verification, a mismatched domain, an invalid payment leg or an accounting discrepancy. Recovery can transfer control to replacement keys after the delay.

2. **Pending recovery blocks spending and cooperative rotation**
   - *Property:* Whenever a recovery request is active (`pending.active = true`), `pay`, `voidOp`, `rotate`, and a second `startRecovery` all revert with `RecoveryPending`. No accepted transition of any kind can decrease vault ETH balance while recovery is pending.
   - *User harm prevented:* A compromised daily key draining the vault while the user is waiting out the 48-hour recovery delay, or an attacker overwriting an in-flight recovery.

3. **Exact 48-hour timelock & 7-day finalization window (Locked Decision D6)**
   - *Property:* Given a well-formed vault, an active request, the matching pending ID and an epoch below `U64_MAX`, `finalizeRecovery` succeeds if and only if `startTime + 48h ≤ timestamp < startTime + 48h + 7d`. At `startTime + 48h - 1` it reverts with `RecoveryNotEligible`; at `startTime + 48h` and `startTime + 48h + 7d - 1` it succeeds; at `startTime + 48h + 7d` it reverts with `RecoveryExpiredError`. `expireRecovery` reverts with `RecoveryNotExpired` before `startTime + 48h + 7d` and clears `_pending` (retaining old keys and bumping `epoch`) at or after expiry. `cancelRecovery` reverts with `RecoveryExpiredError` at or after `expiresAt`.
   - *User harm prevented:* Instant hostile takeover via a stolen recovery key (bypassing the 48h alarm window), or stale forgotten recovery requests being finalized weeks later.

4. **Atomic key rotation, cancellation veto, and key distinctness**
   - *Property:* Both `dailyPk` and `recoveryPk` remain non-zero and distinct across every reachable state (including constructor, cooperative `rotate`, and `finalizeRecovery`). Cooperative `rotate` requires both current keys plus `BKVPK001` role-separated possession proofs for each changed key (`MASK_DAILY`, `MASK_RECOVERY`, or `MASK_BOTH`). `startRecovery` requires the current recovery key plus possession proofs from two fresh, non-zero, distinct replacement keys different from both current keys. `cancelRecovery` requires the recovery key (daily key has no veto), clears `_pending`, bumps `epoch`, retains existing keys, and causes `finalizeRecovery` in the resulting state to return `NoPendingRecovery`. `finalizeRecovery` atomically installs both replacement keys, clears `_pending`, bumps `epoch`, and blocks re-finalization.
   - *User harm prevented:* Bricking a vault with a zero key or a key the user does not possess, collapsing daily/recovery separation into one key, or racing a cancelled/finalized recovery a second time.

5. **Non-decreasing counters, counter exhaustion safety, and replay immunity**
   - *Property:* All four counters (`epoch`, `ordinarySeq`, `controlSeq`, `recoverySeq`) are monotonically non-decreasing across every reachable trace and revert with `CounterExhausted` at `2^64 - 1` rather than wrapping. No previously accepted `pay`, `voidOp`, `rotate`, `startRecovery`, or `cancelRecovery` can ever be replayed in any future reachable state. Executing `voidOp` permanently invalidates any `pay` signed for the same `ordinarySeq`. Any `epoch` bump permanently invalidates all pending `pay`, `voidOp`, `rotate`, and `startRecovery` operations signed under earlier epochs.
   - *User harm prevented:* Double-spending via signature replay, executing a previously voided payment, or replaying stale pre-rotation/pre-recovery signatures after keys change.

6. **Deployment immutability, reentrancy guard, and fail-closed factory**
   - *Property:* `selfAddr`, `verifier`, and `profileId` never change across any execution trace. Every modeled state-changing action except `receive` reverts with `ReentrantCall` whenever `_locked ≠ 1`. `PQVaultFactory` rejects zero verifier, empty verifier code, zero `profileId`, or zero/equal initial keys; deploys cleanly when no code exists; is idempotent only when existing code at the predicted CREATE2 address matches both pinned `VERIFIER` and `PROFILE_ID`; and fails closed with `UnexpectedExistingCode` on mismatched or non-vault code.
   - *User harm prevented:* Verifier/profile hijacking, reentrancy during ETH transfers, or silently returning a malicious contract at a collided/mismatched CREATE2 address.

7. **Non-vacuity**
   - *Property:* `vault_reachable_witness` constructs a concrete `mkVault` call that succeeds and satisfies `WellFormedVault`.
   - *User harm prevented:* Vacuously true inductive invariants over an uninhabited state predicate.

---

## Exact File & Function Coverage Record

| Solidity Source | Solidity Function / Section | Lean Model (`formal/Formal/PQVault.lean`) | Theorems (`formal/Formal/Invariants.lean`) |
| --- | --- | --- | --- |
| `contracts-pq/src/PQVault.sol:12-46` | Protocol & timing constants (`MAGIC_*`, `OP_*`, `ROLE_*`, `MASK_*`, `RECOVERY_DELAY`, `RECOVERY_FINALIZE_WINDOW`, `RECIPIENT_CALLER_HEADROOM`) | Top-level constants (`MAGIC_OP`, ..., `U64_MAX`) | Used directly across all theorems |
| `contracts-pq/src/PQVault.sol:48-86` | Storage layout & 15 custom errors | `VaultState`, `PendingRecovery`, `VaultError` | `WellFormedVault`, `PendingWellFormed` |
| `contracts-pq/src/PQVault.sol:140-145` | `nonReentrant` modifier | `s.locked != 1` guard on all 7 non-`receive` actions | `step_reentrant_rejected` |
| `contracts-pq/src/PQVault.sol:147-176` | `constructor` | `mkVault` | `mkVault_wellFormed`, `vault_reachable_witness` |
| `contracts-pq/src/PQVault.sol:178-180` | `receive` | `receive` | `receive_balance_exact`, `step_balance_equation`, `trace_balance_conservation` |
| `contracts-pq/src/PQVault.sol:182-188` | `verifier`, `profileId` immutables | `VaultState.verifier`, `VaultState.profileId` | `step_immutables_unchanged`, `reachable_immutables_unchanged` |
| `contracts-pq/src/PQVault.sol:211-251` | `pay` | `pay`, `sumLegs`, `legsValid` | `pay_requires_daily_authorization_and_domain`, `sumLegs_pos_of_valid`, `only_pay_decreases_balance`, `pay_blocked_during_recovery`, `no_balance_decrease_during_recovery`, `pay_balance_exact`, `pay_counter_exhausted`, `pay_replay_fails`, `epoch_bump_invalidates_prior_pay` |
| `contracts-pq/src/PQVault.sol:254-267` | `voidOp` | `voidOp` | `voidOp_spec`, `voidOp_blocked_during_recovery`, `voidOp_replay_fails`, `voidOp_invalidates_pay_at_same_seq`, `epoch_bump_invalidates_prior_voidOp` |
| `contracts-pq/src/PQVault.sol:272-345` | `rotate` | `rotate`, `rotateConfigOk`, `rotateProofsValid` | `rotate_requires_dual_keys_and_domain`, `rotate_blocked_during_recovery`, `rotate_counter_exhausted`, `rotate_replay_fails`, `epoch_bump_invalidates_prior_rotate` |
| `contracts-pq/src/PQVault.sol:349-414` | `startRecovery` | `startRecovery` | `startRecovery_requires_recovery_key_and_possessions`, `startRecovery_blocked_during_recovery`, `startRecovery_replay_fails`, `epoch_bump_invalidates_prior_startRecovery` |
| `contracts-pq/src/PQVault.sol:417-439` | `cancelRecovery` | `cancelRecovery` | `cancelRecovery_requires_recovery_key`, `cancelRecovery_fails_at_or_after_expiry`, `cancelRecovery_fails_when_inactive`, `cancelRecovery_replay_fails`, `cancelRecovery_clears_pending_and_blocks_finalize` |
| `contracts-pq/src/PQVault.sol:443-466` | `finalizeRecovery` | `finalizeRecovery` | `finalizeRecovery_spec`, `finalizeRecovery_iff_window`, `finalizeRecovery_fails_before_48h`, `finalizeRecovery_succeeds_at_48h`, `finalizeRecovery_succeeds_at_window_last_second`, `finalizeRecovery_fails_at_expiry`, `finalizeRecovery_fails_when_inactive`, `finalizeRecovery_wrong_pid`, `finalizeRecovery_atomic_rotation` |
| `contracts-pq/src/PQVault.sol:470-484` | `expireRecovery` | `expireRecovery` | `expireRecovery_spec`, `expireRecovery_fails_before_expiry`, `expireRecovery_succeeds_at_expiry`, `expireRecovery_fails_when_inactive`, `expireRecovery_wrong_pid` |
| `contracts-pq/src/PQVault.sol:486-542` | `_validateHeader` | `validateHeader` | `validateHeader_ok`, `validateHeader_seq_ne`, `validateHeader_epoch_ne` |
| Multi-step execution | Arbitrary call sequences | `VaultAction`, `step`, `Reachable` | `step_preserves_wellFormed`, `reachable_wellFormed`, `keys_always_nonzero_and_distinct`, `pending_recovery_consistent`, `step_balance_equation`, `trace_balance_conservation`, `step_counters_monotone`, `reachable_counters_monotone` |
| `contracts-pq/src/PQVaultFactory.sol:25-88` | `constructor`, `createVault` | `FactoryConfig`, `ExistingCode`, `mkFactory`, `createVault` | `mkFactory_rejects_invalid_config`, `mkFactory_ok`, `factory_rejects_invalid_keys`, `factory_deploys_on_none`, `factory_idempotent_on_matching_deployment`, `factory_fails_closed_on_mismatched_code`, `factory_fails_closed_on_non_vault_code` |
| Axiom & `sorry` gate | All `Blacksmith.PQVault` theorems | `formal/Formal/AxiomAudit.lean` | `#print axioms` (66 theorems) + `Lean.collectAxioms` kernel gate (all 292 `Blacksmith` theorems) |

---

## Honest Scope, Bounds, and Assumptions

**Proved in Lean 4:**
- Abstract state-machine transitions, access control, domain-separation header checks, role-separated possession checks, balance conservation, counter monotonicity, replay immunity, exact recovery window boundaries, and factory fail-closed branching.

**Assumptions and limits:**
1. **Cryptographic soundness (`CryptoModel`):** `ISLHDSAVerifier.verify` and `keccak256` (`computePendingId`) are modeled as abstract pure functions. Collision resistance of SHA-256 / Keccak-256, EUF-CMA security of FIPS 205 SLH-DSA-SHA2-128s, and EVM SHA-256 precompile equivalence are NOT proved in Lean; example behavior is tested by `contracts-pq/test/SLHDSAVerifier.t.sol` and `pq-protocol/vectors/`.
2. **Solidity compiler, EVM opcodes, and assembly wire decoding:** `OpHeader` and `PayLeg` model the decoded fields of the 97-byte `BKVLT001` header and 52-byte payment legs. Exact `calldataload` bit-shifting in `_validateHeader` / `_readAddress` / `_readBytes32` / `_readUint256`, Solidity 0.8.30 compiler correctness, and EVM gas metering (`gasleft()`, 63/64 rule, 30,000-gas recipient cap) are out of scope for Lean and only example executions are exercised by `contracts-pq/test/PQVault.t.sol` and `contracts-pq/test/PQVaultInvariant.t.sol`. Decoded fields must correspond to the separate raw bytes.
3. **Unbounded `Nat` vs fixed-width Solidity integers:** Lean uses `Nat` for `balance`, `timestamp`, and `sumLegs`. In Solidity 0.8.30, checked arithmetic reverts on `uint256` overflow in `totalAmount += amount` and `uint64` overflow in `startTime + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW` (timestamps beyond year ~584 billion). Because Solidity reverts atomically on overflow, every successful Solidity transition stays within the modeled `Nat` semantics.
4. **CREATE2 address determinism & forced ETH (`selfdestruct` / coinbase):** `PQVaultFactory.createVault` assumes `new PQVault{salt: salt}(...)` deploys at `predictVault(...)` (checked at runtime by `if (vault != predicted) revert`). Forced ETH sent via coinbase/selfdestruct bypasses `receive()`; `PQVault` never caches balance in storage and always reads `address(this).balance`, so forced ETH only increases available balance and cannot break solvency.
5. **Atomic payment.** The exact balance theorem assumes no incoming ETH inside a payment. The model summarizes per-leg calls with one gas input and one transfer result. It omits callback observations, nested deposits, event ordering and error arguments.
6. **Manual correspondence:** Lean does not compile Solidity directly. Correspondence between `contracts-pq/src/PQVault*.sol` and `formal/Formal/PQVault.lean` is maintained by disciplined code review and anchored by `sync_commit`.

---

## Cold-Agent Operating Guide

### 1. Check whether a change touches verified code

Run:

```bash
git diff --name-only <sync_commit>..HEAD -- contracts-pq/src/PQVault.sol contracts-pq/src/PQVaultFactory.sol formal/
```

(Using `sync_commit: 9fb270be0f74a168955b15e14c9521732e30766e` from this file's frontmatter.)
- If the output is empty, verified code has not drifted since `sync_commit`; running `cd formal && lake build && lake env lean Formal/AxiomAudit.lean` is a fast sanity check.
- If `PQVault.sol` or `PQVaultFactory.sol` changed, inspect every changed line against `formal/Formal/PQVault.lean` before trusting a green `lake build` (remember: Lean checks the model, not Solidity directly).

### 2. Distinguish a real contract bug from a modeling error

When updating `formal/Formal/PQVault.lean` to mirror a Solidity change causes `lake build` to fail on a theorem in `formal/Formal/Invariants.lean`:
First distinguish a proof script failure from a counterexample. Replay any counterexample against Solidity in order, checking each precondition and the model assumptions. Correct the model if a step is impossible. Report a product bug only when every step is possible and violates the intended promise. Preserve the property unless evidence documents an intentional change. Keep any authorized product fix separate from verification changes.

### 3. Update verification when a promise intentionally changes

If a protocol decision deliberately changes a verified property (for example, changing `RECOVERY_DELAY` or adding a new `VaultAction`):
1. Update the Solidity contract and its Foundry unit/invariant tests.
2. Update `formal/Formal/PQVault.lean` to match the new Solidity line-for-line.
3. Update the affected theorem(s) in `formal/Formal/Invariants.lean` and register any new exported theorems in `formal/Formal/AxiomAudit.lean`.
4. Run `cd formal && lake clean && lake build && lake env lean Formal/AxiomAudit.lean` and confirm `0` errors, `0` warnings, `0` `sorryAx`, `0` custom axioms.
5. Update the plain-English properties and coverage table in this skill and `formal/README.md`.

### 4. Advance `sync_commit` only after confirming correspondence

Never bump `sync_commit` merely because `lake build` exited `0`. Only advance `sync_commit` after:
1. Auditing every diff hunk in `contracts-pq/src/PQVault.sol` and `contracts-pq/src/PQVaultFactory.sol` against `formal/Formal/PQVault.lean`.
2. Confirming `cd formal && lake clean && lake build && lake env lean Formal/AxiomAudit.lean` passes cleanly.
3. Committing the contract + proof changes first, then recording that exact commit SHA in `sync_commit` in this skill's frontmatter and body.

For routine drift upkeep across commits, run `/maintain-formal-verification-skill`.
