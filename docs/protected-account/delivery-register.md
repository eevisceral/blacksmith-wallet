# Blacksmith PQ Protected Accounts — Delivery & Evidence Register (W00–W17)

**Baseline commit:** `e3a499b6c74f266cff0cac0aaffa2894e5289c85` (`main`)
**Unified integration branch:** `pq-protected-accounts`
**Active delivery spec:** [docs/protected-account/implementation-plan.md](implementation-plan.md) (v1.1, Dec 4, 2026)
**First-release `profileId`:** `0x56636da62bc56c219e33f2440e3a222dd2aa05b114415cb6cea06ea53b67c952`

---

## 1. Locked Engineering Decisions (`D1`–`D10`)

| ID | Topic | Locked Resolution | Status |
| --- | --- | --- | --- |
| **D1** | Accountable owners & gate signers (`W00`, `G0`) | Engineering lead / automated in-repo gate evidence register (`docs/protected-account/delivery-register.md`) tracking commit SHAs, test commands, gas receipts, and gate sign-offs. | Locked |
| **D2** | Phased execution slice | Execute **Phase 1 (W00–W04)** first (governance + `pq-protocol` canonical codec/vectors + FIPS 205 verifier qualification + isolated `contracts-pq/` vault & factory), then **Phase 2 (W05–W08)** (Rust signer + chain evidence), **Phase 3 (W09–W14)** (UI + migration + MCP + `SKILL.md`), **Phase 4 (W15–W17)** (release bootstrap + E2E + pilot). | Locked |
| **D3** | Toolchain provisioning (`W00`, `O01`) | Provisioned in user space and verified on baseline: Node `v22.24.0`, Foundry `v1.10.1` (`forge`, `cast`, `anvil`, `solc 0.8.24` for V1 and `solc 0.8.30` for `contracts-pq/`), `bun 1.4.4`, Rust `1.83.0`. | Verified |
| **D4** | Desktop signer runtime & FIPS 205 library (`Q01`, `W03`, `W06`) | Rust workspace (`signer/`) using pure-Rust FIPS 205 SLH-DSA-SHA2-128s, Argon2id + AEAD encrypted keystores, zeroized secret buffers, verify-before-export fault check. Never ship `pq-code-package/slhdsa-c`. | Locked |
| **D5** | Browser ↔ Desktop Signer local handoff (`C02`, `W02`, `W06`) | Authenticated localhost loopback daemon (`127.0.0.1`, one-time correlation ID, Origin/peer auth, strict payload cap, expiry) with mandatory offline file transfer (`*.bkv-intent.json` / `*.bkv-signed.json`) fallback. | Locked |
| **D6** | Recovery timing exact interpretation (`Q02`, `Q05`, `§4.3`) | Finalization window is `[start + 48h, start + 48h + 7d)` (48-hour timelock followed by a full 7-day finalization window). Expiry cleanup `expireRecovery` becomes eligible at `block.timestamp >= start + 48h + 7d`. | Locked & Implemented |
| **D7** | Chain-evidence verification (`Q04`, `W05`, `N01–N02`) | Multi-RPC Ethereum L1 chain-evidence state machine (`Verified` / `Degraded` / `Disputed` / `Reconciling`), block-pinned reads, code-hash verification, EIP-1186 proof check, local validating EL+CL route, preserving exclusive custom RPC with no public fallback. | Locked |
| **D8** | Hash-based PQ release trust root (`Q03`, `W13`, `O02`) | TUF-style update architecture with hash-based (PQ-safe) authenticity anchor and >= 2 independent distribution routes, pinned inside `AccountDescriptor`. | Locked |
| **D9** | Optional operated sponsor (`Q06`, `W10`) | Direct funded outer-payer submission (connected browser wallet + standalone offline CLI) is mandatory; defer optional `sponsor/` relay service until Q06 capital, hot-wallet isolation, privacy retention, and staffing are approved. | Locked |
| **D10** | V1 contract & freeze isolation (`W08`, `W13`) | Keep existing V1 `onchain-ui/contracts/` (`solc 0.8.24`, `cancun`, `optimizer_runs = 1`) completely untouched so V1 `AccountFactory` (`0xC1df2Df0C959FE14c453de649591Ac9AD6262Dbf`) and existing `VersionHost` (`0x6d5AEFb40ea3C0Ed10895F0b861Afeb72D6077DC`) remain immutable. Isolate all PQ contracts in `contracts-pq/` (`solc 0.8.30`, `prague`, `via_ir = true`, `optimizer_runs = 200`, `bytecode_hash = "none"`). | Locked & Verified |

---

## 2. First-Release Scope Freeze (W01)

- **Network & Asset:** Ethereum L1 (`chainId == 1`), **native ETH only** (`1–8` empty-calldata legs per `PAY`, `30,000`-gas effective recipient budget with `30,477`-gas EIP-150 caller headroom).
- **Cryptography:** Fixed-profile **FIPS 205 pure external SLH-DSA-SHA2-128s** with empty context (`0x00 || 0x00 || M`), 32-byte public keys, 7,856-byte signatures, max onchain signed message 514 bytes.
- **Authority:** Immutable `PQVault` deployed via permissionless CREATE2 `PQVaultFactory`. Daily key (`PAY`, `VOID`, joint `ROTATE`), offline recovery key (`START_RECOVERY`, `CANCEL_RECOVERY`, joint `ROTATE`), permissionless `finalizeRecovery` (`[start + 48h, start + 48h + 7d)`) and `expireRecovery` (`>= start + 48h + 7d`). Zero ECDSA owner, zero admin/upgrade/module/guard, zero vault gas reimbursement.
- **Launch claim (post-qualification, verified deployed L1 ETH only):** *"This vault independently verifies post-quantum authorization for spending and key changes. Settlement and availability depend on the selected network, and token balances remain subject to their issuer’s rules."*
- **Deferred (Post-G5):** Exact payment plans & narrow cancellation (W18), Ethereum USDC → Base ETH → Base USDC (W19), Safe ERC-1271 / alternate PQ profiles (W20).

---

## 3. W03–W04 Measured Evidence (Q01 & Q02)

### Standalone Verifier Comparison (`SLHDSASHA2128sSimple` vs `SLHDSASHA2128sOpt`, `solc 0.8.30`, `prague`, `via_ir`, `runs=200`)

| Metric | `SLHDSASHA2128sSimple` | `SLHDSASHA2128sOpt` (8/4/2/1 WOTS+) | Delta |
| --- | ---: | ---: | ---: |
| Runtime bytecode size | 1,452 B | 1,719 B | +267 B |
| Initcode size | 1,478 B | 1,745 B | +267 B |
| `void_97b` verify gas | 932,825 | 896,222 | -36,603 (-3.9%) |
| `pay_single_150b` verify gas | 927,199 | 889,288 | -37,911 (-4.1%) |
| `possession_rotate_171b` verify gas | 893,915 | 860,268 | -33,647 (-3.8%) |
| `pay_max_batch_514b` verify gas | 949,685 | 910,026 | -39,659 (-4.2%) |

- **NIST ACVP Conformance (`T03`):** Reference Node implementation (`pq-protocol/test/slh-dsa-ref.mjs`) matched **28/28** official NIST FIPS 205 ACVP `SLH-DSA-SHA2-128s` vectors (`tgId 19` external pure + `tgId 31` internal). Both Solidity verifiers matched 100% on all 4 canonical signed vectors (`97B`, `150B`, `171B`, `514B`), rejected all negative mutations/lengths, reverted cleanly on gas starvation, and passed exhaustive 16-digit (`0..15`) WOTS+ 8/4/2/1 equivalence checks.

### Integrated `PQVault` & `PQVaultFactory` Gas & EIP-7623 / EIP-7825 Bounds (`T04`–`T11`)

| Operation | Measured Execution Gas | EIP-7623 Calldata Floor | Engineering / EIP-7825 Ceiling | Status |
| --- | ---: | ---: | ---: | --- |
| `PQVaultFactory` deploy | 2,051,959 | — | 11,744,051 (70% EIP-7825) | PASS |
| `createVault` (CREATE2 `PQVault`) | 1,820,429 | — | 11,744,051 (70% EIP-7825) | PASS |
| `pay` (1-leg, 1 sig) | 1,115,156 | 339,970 | 5,000,000 | PASS |
| `pay` (8-leg max batch, 1 sig) | 1,389,336 | 345,340 | 10,000,000 | PASS |
| `voidOp` (1 sig) | 1,106,765 | ~339,620 | 5,000,000 | PASS |
| `cancelRecovery` (1 sig) | 1,093,305 | ~340,000 | 5,000,000 | PASS |
| `startRecovery` (3 sigs) | 3,286,218 | 970,340 | 10,000,000 | PASS |
| `rotate` (both keys, 4 sigs) | 4,196,699 | 1,285,450 | 10,000,000 | PASS |
| `finalizeRecovery` (permissionless) | 70,913 | — | 5,000,000 | PASS |
| `expireRecovery` (permissionless) | 59,688 | — | 5,000,000 | PASS |

---

## 4. Phase 1–4 Integration & Full Repo Verification Summary

### Verified Commits on `pq-protected-accounts`

| Phase | Work Packages | Commit SHA | Summary |
| --- | --- | --- | --- |
| Baseline | — | `e3a499b` | V1 Blacksmith wallet baseline (`main`) |
| Phase 1 | W00–W04 | `660f29e`, `80ef428`, `6c5d972` | Governance docs, `pq-protocol/` canonical codec & golden vectors, isolated `contracts-pq/` FIPS 205 verifiers, `PQVault`, `PQVaultFactory` |
| Phase 2 | W05–W08 | `2ad1926` | Rust `signer/` workspace (`pq-core`, `pq-keystore`, `pq-evidence`, `pq-daemon`, `pq-cli` / `blacksmith-signer`) |
| Phase 3 | W05, W09–W14 | `6b4c0e2`, `ce3319b`, `87a4747` (merged at `e631f84`) | Browser `pq-protocol/evidence.mjs`, 5 non-custodial PQ MCP tools + `pq_delivery` policy, unified browser UI + V1 migration + `SKILL.md` + freeze |
| Phase 4 | W15–W17 | `a35e8a1`, `dec760f`, `c7cae6e`, `c3766ff` | `release/` TUF hash-anchored PQ release manifest & cross-component E2E, security audit remediations + Foundry fuzz/invariant suite, PQ UI design/a11y/RPC exclusivity polish |
| Phase 5 (Engineering Closure) | W05–W17 | `45851de` | Live headless-Chrome + injected EIP-1193 wallet + `127.0.0.1` `blacksmith-signer daemon` + Anvil E2E test (`pq-browser-e2e.test.mjs`, fixing `BigInt` SignedEnvelope UI serialization), Rust cross-platform portability & `-D warnings` clippy clean, offline SLH-DSA-SHA2-128s release root ceremony & dual-mirror quorum verification (`release/`), consensus checkpoint / light-client hook (`pq-evidence` + `pq-protocol/evidence.mjs`), and cross-platform `.github/workflows/pq-ci.yml` |
| Phase 6 (Formal Verification, Hardening & Audit) | W00–W17 | `d8e8eb1`, `01fbd91`, `fd01a4a`, `d73cbe3`, `6212419`, `0da28cd`, `5e0c198`, HEAD | Lean 4 machine-checked formal verification suite (`formal/`, 66 exported theorems / 292 total `Blacksmith` namespace theorems audited via `Lean.collectAxioms` kernel gate, 0 `sorry`s, 0 custom axioms, `formal-lean` CI job + `sync_commit` freshness gate), TCB/UI minimality & vault-first positioning pass, PQ UI inline validation / race guards / error handling, Beacon finalized checkpoint fetcher (Rust + JS), EIP-7623 Prague gas verification, one-command `sync-pins.mjs`, dual-mirror ceremony test, and final smart-contract security audit + adversarial Foundry edge-case tests & doc cleanup |

### Full Repo Verification Results

| Suite | Command | Result |
| --- | --- | --- |
| Lean 4 Formal Verification | `(cd formal && lake build && lake env lean Formal/AxiomAudit.lean)` + `sync_commit` gate | **PASS** — 0 errors, 0 warnings, 0 `sorry`s, 0 custom axioms (**66 exported theorems** `#print axioms`, **292 total `Blacksmith` namespace theorems** verified by `Lean.collectAxioms` kernel gate; `sync_commit` `fd01a4a` clean against `contracts-pq/src/`) |
| V1 + MCP + Freeze + V1 Contracts | `npm test` + `node onchain-ui/dev/pin-check.mjs` + `node onchain-ui/dev/sync-pins.mjs --check` | **PASS** — syntax check OK (`82 files`), `userop.selfcheck.mjs` OK, Node test suite: **59 passed, 0 failed, 2 skipped** (61 total), V1 Foundry (`onchain-ui/contracts`): **34 passed, 0 failed, 0 skipped** (4 suites) |
| PQ Protocol + PQ UI + Live Browser E2E + Release | `node --test pq-protocol/test/*.test.mjs onchain-ui/dev/pq-ui.test.mjs onchain-ui/dev/pq-browser-e2e.test.mjs release/test/*.test.mjs` | **PASS** — **23 passed, 0 failed, 0 skipped** (23 total), including live headless-Chrome `dist/index.html` + injected EIP-1193 wallet + `127.0.0.1` `blacksmith-signer daemon` (`TerminalApprover` + Bearer auth + `Disputed` rejection) + Anvil `PQVault` E2E, cross-component Rust → MCP/JS → Anvil E2E, EIP-7623 Prague gas tests, Beacon finalized checkpoint fetcher tests, and offline SLH-DSA-SHA2-128s root ceremony + dual-mirror quorum verification |
| PQ Contracts (`contracts-pq/`) | `(cd contracts-pq && forge test -vv)` | **PASS** — **25 passed, 0 failed, 0 skipped** (4 suites: `PQVaultFactoryTest` 5/5, `SLHDSAVerifierTest` 4/4, `PQVaultTest` 10/10, `PQVaultInvariantTest` 6/6 including 256-run / 128,000-call stateful invariants, 512 fuzz runs, and adversarial edge-case tests; 0 `solc` warnings) |
| Rust Signer Workspace (`signer/`) | `(cd signer && cargo test --workspace --locked && cargo clippy --workspace --all-targets -- -D warnings)` | **PASS** — **21 passed, 0 failed, 0 ignored** (`cli_e2e` 1/1, `pq-core` `golden_vectors` 5/5, `pq-daemon` 3/3, `pq-evidence` 10/10 incl. Beacon finalized checkpoint fetcher, `pq-keystore` 2/2); `cargo clippy --workspace --all-targets -- -D warnings` clean (**0 warnings**) |
| Freeze & V1 Pin Invariance | `npm run pin` + `sync-pins.mjs --check` + `git diff origin/main` | **PASS** — `onchain-ui/dist/index.html` = `218,891 B`, **9 chunks** (`<= 16` EIP-170 ceiling), `eip3541Clean: true`, `PAGE_KECCAK` `0xb4d3945a3e033e297ad90f0c7056f6f80b586fae900d488e07396af5cf98a41f`, `VERSION_HOST` `0x8cFE5bE35360744f0344fF469229499688921891`, V1 `AccountFactory` `0xC1df2Df0C959FE14c453de649591Ac9AD6262Dbf`; `0` diff lines on V1 `onchain-ui/contracts/src/` and `onchain-ui/contracts/foundry.toml` |

---

## 5. Gate Status Register (`G0`–`G5`)

| Gate | Scope | Status | Evidence |
| --- | --- | --- | --- |
| **G0** | Design ready (W00–W02) | **PASSED** | Baseline `e3a499b` verified (`npm test`, `npm run pin`), `D1`–`D10` locked (`660f29e`), `pq-protocol/` codec + golden vectors (`80ef428`, `T02`). |
| **G1** | Technical feasibility (W03–W04, W06) | **PASSED** | `contracts-pq/` verifier + vault + factory (`6c5d972`, `18/18` Foundry tests, gas & EIP-7623/7825 bounds verified); Rust `signer/` workspace (`2ad1926`, `19/19` cargo tests, cross-verified byte-for-byte with `pq-protocol/` golden vectors and onchain `SLHDSASHA2128sOpt`). |
| **G2** | End-to-end integration & release candidate (W05–W14, W15–W17 tooling) | **PASSED (All Engineering Proofs Closed; Public Testnet Rehearsal & Usability Study Human-Gated)** | Unified branch `pq-protected-accounts`: all 6 verification suites passing (Lean 4 66 exported / 292 total theorems / 0 `sorry`s / 0 custom axioms + `sync_commit` gate, `npm test` 59+34, PQ Node + browser E2E + release 23/23, `contracts-pq` 25/25, Rust 21/21 + 0 clippy warnings, V1 invariance 0 diff lines), freeze `9/16` chunks (`218,891 B`, `eip3541Clean: true`), Beacon finalized checkpoint fetcher verified in Rust + JS, EIP-7623 Prague gas verified on Anvil, offline SLH-DSA-SHA2-128s release root ceremony + dual-mirror quorum verification passing, live headless-Chrome + injected wallet + `127.0.0.1` `pq-daemon` + Anvil E2E passing, and cross-platform CI matrix (`.github/workflows/pq-ci.yml`) committed. Remaining items are human-gated: external security audits, public testnet/mainnet deployment, moderated WCAG/adversarial usability study, and monitored L1 pilot. |
| **G3** | External security review (W15) | **READY FOR EXTERNAL REVIEW (Human-Gated)** | Candidate commit + reproducible `release/` TUF hash-anchored manifest & SHA-256 artifact inventory ready for independent cryptography, contract, client, and release-root auditors. |
| **G4** | Controlled mainnet (W16) | **PENDING HUMAN AUTHORIZATION** | Requires G3 sign-off, distinct human deployer/verifier, Foundry `--account` L1 broadcast, and live `T24` round-trip/recovery/exit rehearsal. |
| **G5** | Pilot & GA (W17) | **PENDING PILOT** | Requires G4 sign-off and `>= 14`-day monitored L1 ETH pilot. |
