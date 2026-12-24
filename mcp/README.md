# Blacksmith wallet MCP

A stdio MCP server with no npm dependencies for the Blacksmith Kernel wallet (Kernel 0.2.4 / EntryPoint v0.6 on Ethereum and Base). Node 20+ runs it. Foundry `cast` signs. Reads, drafts, **signs UserOps**, and **submits `EntryPoint.handleOps`** under a local policy. MIT, no bundler, no paymaster, no backend.

**Threat model.** Agent hosts are prompt-injection hostile. Private keys, mnemonics, passphrases, and session private keys never appear in tool results or logs. The owner file is a Web3 secret-storage V3 keystore (scrypt N=262144, r=8, p=1, aes-128-ctr) at mode 0600. That N is geth `StandardScryptN`. `cast wallet new` writes N=8192 and prints the private key, so this wallet does not use it. A file with N=8192 is refused before `cast` is asked to decrypt it. It is not a Foundry keystore. A new file is decrypted once before it is kept, the same check as geth `StoreKey`. Foundry `--account` is only the deploy wrapper (`onchain-ui/dev/deploy.mjs`), which refuses `--private-key`. The passphrase is `BLACKSMITH_KEYSTORE_PASS_FILE` (mode 0600), or on a Mac the login keychain item `blacksmith-v1-keystore` / `owner`. Do not set `BLACKSMITH_KEYSTORE_PASS`. It is ignored. Never pass a secret as a tool argument, and do not put the passphrase in `mcp.json`. Unlock allows signing until `BLACKSMITH_UNLOCK_TTL_MS` (default 15 minutes) and does not keep the private key. Each signature is produced by Foundry `cast` (`wallet sign` and `mktx`) from the keystore file and a mode-0600 password file. The private key is not decrypted in this process. `cast` must be on PATH. `userOpHash` is packed locally from the UserOp and the chain you named. A node cannot substitute the bytes that get signed. `sign_userop` does not return the signature. `submit_userop` broadcasts only a UserOp this process signed. On a Mac, the passphrase can live in the login keychain (`security add-generic-password -s blacksmith-v1-keystore -a owner`) instead of a file. The keychain is still readable by this user. A process running as this user can still read the passphrase file and the key during a signature. Geth does not claim otherwise. `submit_userop` is dry-run unless `live: true` plus `~/.blacksmith/policy.json` plus an exclusive RPC (tool `rpc` or Alchemy, not the public snapshot).

**Signing.** Two first-class paths: an encrypted **owner keystore** (ECDSA-sudo, the same `0x00000000 ‖ 65-byte` packing the wallet uses) and **Kernel v2 session keys** on the EntryPoint v0.6 session-key validator (`0x5C06CE2b673fD5E6e56076e40DD46aB67f5a72A5`). Agents prefer a session key when it is unlocked and covers the call; owner sudo is the fallback. Encoding stays in `onchain-ui/kernel.mjs`. Direct `handleOps` from an EOA — session-signed ops prefer a dedicated low-balance **relayer keystore** (`relayer.keystore.json`, `node mcp/keystore-cli.mjs relayer-generate`, optional `BLACKSMITH_RELAYER_PASS_FILE`) so outer gas can be paid without unlocking the owner keystore; owner-signed ops default to the owner EOA.

**Privilege-separated signer daemon (`mcp/daemon/signerd.mjs`).** Run `node mcp/daemon/signerd.mjs --socket ~/.blacksmith/signerd.sock` (mode `0600`, optional `--token-file` / `--owner` / `--allow-uid`) to isolate keystores, sessions, spend accounting, and `cast` behind a local Unix domain socket. Point `mcp/server.mjs` at it with `--signerd <path>` or `BLACKSMITH_SIGNERD_SOCK`. By default `signerd` requires an owner-signed `policy.json.sig` (`node mcp/keystore-cli.mjs sign-policy`) and refuses any tampered or unsigned `policy.json`.

## Install (Cursor, about a minute)

No build — Node 20+ (or bun) and a clone of this repo.

1. `git clone https://github.com/eevisceral/blacksmith-wallet.git`
2. Optional owner key. Put the passphrase in a mode-0600 file and the raw key in another, then delete the key file after import. `BLACKSMITH_KEYSTORE_PASS_FILE=~/.blacksmith/passphrase BLACKSMITH_IMPORT_KEY_FILE=~/.blacksmith/import.key node mcp/keystore-cli.mjs import`
3. Copy `mcp/policy.example.json` to `~/.blacksmith/policy.json` and tighten allowlists.
4. Add to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "blacksmith-v1-wallet": {
      "command": "node",
      "args": ["/absolute/path/blacksmith-wallet/mcp/server.mjs"],
      "env": {
        "BLACKSMITH_KEYSTORE_PASS_FILE": "/Users/you/.blacksmith/passphrase",
        "ALCHEMY_API_KEY": "(optional; exclusive JSON-RPC + Portfolio/Transfers like the wallet)"
      }
    }
  }
}
```

Do not put the passphrase in a chat or in this JSON file. `chmod 600` the passphrase file (one line, no extra words). `keystore` action `unlock` reads it at call time. Auto-unlock on start is intentionally not a thing. Unlock keeps the address until the TTL. This process does not hold the private key. A same-user process can still read the passphrase file or the keychain item, and `cast` has the key while a signature runs.

5. Restart the MCP server. Ask: "resolve the Kernel account for EOA 0x… on Base".

## Tools available to the operator and owner profiles (22)

| Tool | What it does |
| --- | --- |
| `resolve_account` | EOA + chain → Kernel address (legacy reconnect / page factory / rescue) + deployed / nonce / deposit / validators. |
| `get_balances` | Kernel ETH, EntryPoint deposit, ERC-20 `balanceOf`. |
| `list_tokens` | Alchemy Portfolio when a key is set; else majors + optional Transfer walk. |
| `get_activity` | Alchemy Transfers when a key is set; else `eth_getLogs`. Cap 256. |
| `prepare_userop` | Unsigned UserOp v0.6 from asset helpers (eth/token/deposit) and/or arbitrary `calls` `[{ to, value, data }]` — execute or executeBatch. Prefund + optional simulate. |
| `explain_userop` | Decode execute/batch, sudo / plugin / enable modes, AA21/23/24. |
| `wallet_url` | VersionHost, canonical `web3://`, and HTTPS gateways (`w3eth.io` and `w3link.io`). The pin is host `html()`, not a gateway. |
| `keystore` | `status` / `unlock` / `lock`. |
| `session` | `status` / `create` / `unlock` / `enable` (execute, then executeBatch) / `revoke`. |
| `sign_userop` | Session if it covers the call, else owner sudo. |
| `submit_userop` | `eth_call` handleOps; broadcast only with `live: true` and exclusive RPC. Aborts if nonce changed. |
| `plan_userops` | Create, run, resume or abort a multi-step plan with dependencies and preconditions. Previews leave saved progress unchanged. Only live execution records step outcomes. Resume after broadcast to check the transaction receipt and matching UserOperationEvent before advancing. Resuming skips previously failed steps. |
| `plan_status` | Inspect a saved plan or list plans by status. |
| `delegation` | Issue, verify, list or revoke narrower sub-agent permissions. |
| `freeze_all` | Trigger the local emergency stop across namespaces and lock signing access. |
| `telemetry` | Inspect spans, counters and latency histograms or export OTLP JSON. |
| `safety_attestation` | Generate or verify a bundle covering policy, integrity, audit and freeze state. |
| `pq_inspect_vault` | Block-pinned Ethereum L1 PQVault inspection: code hash, verifier, profileId, balance, PQ key fingerprints, epoch/sequences, active recovery timers, and `Verified`/`Degraded`/`Disputed`/`Reconciling` chain evidence. |
| `pq_draft_intent` | Draft canonical `BKVLT001` `UnsignedIntent` (`PAY`/`VOID`/`ROTATE`/`START_RECOVERY`/`CANCEL_RECOVERY`) + `BKVPK001` possession messages for handoff to the user's independent local signer or `pq-cli`. Never holds or uses PQ keys. |
| `pq_explain_envelope` | Independently decode raw `BKVLT001` hex, `UnsignedIntent`, or `SignedEnvelope` into exact legs, epoch/sequence, validity window, required authority, and EIP-7623 floor. |
| `pq_simulate_envelope` | Simulate an already user-signed `SignedEnvelope` via `eth_call` + `eth_estimateGas` against Verified block-pinned L1 state and enforce gas ceilings. |
| `pq_deliver_envelope` | Dry-run by default; with `live: true`, exclusive RPC, Verified chain evidence, prior dry-run, and opt-in `pq_delivery` policy, broadcasts an already user-signed envelope using the outer-payer EOA keystore (gas only; zero PQ custody). |

Path: `prepare_userop` → `sign_userop` → `submit_userop` → `submit_userop` with `live: true`. One prepare path: `assets` for sends, `calls` for arbitrary `to`/`value`/`data` (multi-call becomes Kernel `executeBatch`), or both in one UserOp.

## RPC

Same as the wallet: optional `rpc` is exclusive (no public fall-through). Else an Alchemy key (`alchemy` argument or `ALCHEMY_API_KEY`) is exclusive JSON-RPC for that chain plus Portfolio/Transfers. Custom RPC still wins over Alchemy so a local fork cannot race onto live L1. Else the pinned public snapshot. `submit_userop` with `live: true` refuses that public snapshot. Pass `rpc` or Alchemy so the signed `handleOps` tx is not given to a random public node. Dry-run stays allowed on the snapshot. A successful dry-run of the same `userOpHash` is required when `require_dry_run_first` (persisted under `~/.blacksmith/dry-runs.json`). A failed preflight does not count. The RPC receives only the nonce, prefund, and Kernel execution checks before broadcast. EntryPoint validates the signature onchain.

## Policy (`~/.blacksmith/policy.json`)

See `mcp/policy.example.json`. A missing file blocks `sign_userop`, session enable, and live `submit_userop`. `allow_recipients` must list every address the agent may pay, and every token contract it may move. A session enable calls each permission target with that target's 4-byte selector and no ETH, so list those targets too. An empty list is refused. `max_native_wei` is required. It caps ETH, EntryPoint `withdrawTo`, and the UserOp prefund, once per UserOp and again as a lifetime total in `spend.json` (the same `userOpHash` counts once). `max_erc20` is required per token. Transfers accumulate. Standing allowances (`approve`, `increaseAllowance`, `setApprovalForAll`) are refused. Use direct transfers. Review and revoke pre-existing approvals separately with the owner wallet. A missing cap is a refusal. An unrestricted session key is refused unless `allow_unrestricted_session` is true. Any other inner selector is refused unless `allow_arbitrary_calls` is true. Calls to the Kernel itself and to the ECDSA validator are refused. `executeDelegateCall` stays refused. `require_dry_run_first` defaults to true. A zero-value `disable` to the session-key validator is allowed without `allow_arbitrary_calls`. Override the path with `BLACKSMITH_POLICY`. The example ships with a zero ETH cap and a placeholder recipient. Replace both before a real send. `sign_userop` does not return the signature. `submit_userop` broadcasts only a UserOp this process signed. The policy check at sign time is the gate. Live submission records spend before broadcast and serializes updates across processes sharing `BLACKSMITH_HOME`. If a crash leaves `spend.lock`, verify there is no active submit and inspect the ledger before removing the lock file.

## Session keys

`session` `create` stores an encrypted key locally and returns **only** the address. `enable` signs one UserOp on Kernel 0.2.1 (`execute` only) and two on 0.2.2 and later (`execute`, then `executeBatch`). The reply shows each `userOpHash` with an empty signature field. Submit the execute hash and wait until it is in a block before the executeBatch hash. The call is the 4-byte selector to the permission target, with no ETH. A limited session's merkle root is the permission tree. An unrestricted session uses merkle root 0. Its enable still needs one target and one 4-byte selector, because that call is the UserOp. Later calls are not limited to that target. Policy still applies. Later sends use plugin mode `0x00000001`. `revoke` drops local material and can draft `disable(bytes)` via Kernel `execute`.

## Test

From the repo root: `node --test mcp/test/*.test.mjs`. Optional live fork: `FORK_RPC=http://127.0.0.1:8545 node --test mcp/test/fork-sign.test.mjs`.

## Packaging

Run `npm --prefix mcp run pack:release` from the repository root. Install or publish the resulting tarball in `mcp/`. The source directory alone lacks shared wallet and PQ modules.

## Operator boundaries

The Unix socket is the default signer transport. The optional vsock bridge requires an embedding operator to supply a dedicated nonempty `vsockToken` on both peers, distinct from the Unix token. Set `vsockAttestation.requireClientQuote`, `expectedClientMeasurement`, and `verifyClientQuote` on the server. Set `expectedServerMeasurement` and `verifyServerQuote` on the client. Provide real platform evidence via `buildServerQuote` and `clientQuote`. Verification hooks must check the platform signature, freshness, challenge and identity and return true or an explicit successful result. The bundled example quote hash alone does not authenticate hardware. CLI-only vsock startup cannot supply these hooks and fails closed. By default only ping and safety attestation generation are available. `vsockTransactions: true` adds UserOp signing and submission. Administration stays on the Unix socket.

For ERC-7715, instantiate one EIP-1193 provider per trusted caller with `permissionPrincipal` supplied by the host and a synchronous `approvePermission` callback. Show the operator the action, principal, account, chain, signer, expiry and translated permissions. Return exactly true only for that approved request. Revocation affects the local grant and returns unsigned revocation calldata. The operator must separately confirm any on-chain disablement. Review old grants before upgrading since unbound records cannot be revoked through a dapp.
