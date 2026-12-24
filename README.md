# Blacksmith

Open-source, contract-hosted Ethereum accounts with no server to go down:

- **Post-Quantum Onchain Vault (Ethereum L1):** A minimal, immutable native ETH vault (`contracts-pq/`) authorized solely by pure external FIPS 205 SLH-DSA-SHA2-128s signatures — no ECDSA owner, no proxy or upgrade path, no admin key, no token surface, and no vault gas reimbursement. Private keys stay in the independent Rust signer (`signer/`, `blacksmith-signer`), never in the browser or MCP.
- **V1 Kernel Smart Account (Ethereum & Base):** Kernel 0.2.4 / EntryPoint v0.6 smart account operated via EOA `EntryPoint.handleOps` without requiring a bundler, paymaster, or backend.

The UI is one contract on Ethereum and on Base: the same CREATE2 address, staying up as long as Ethereum is.

A stdio MCP (no npm dependencies) lets an agent operate V1 Kernel accounts (`mcp/tools.mjs`) and inspect, draft, explain, simulate, or deliver already-signed PQ vault envelopes (`mcp/pq-tools.mjs` — strictly non-custodial for PQ keys). For V1, the owner file is a Web3 Secret Storage V3 keystore (geth-standard scrypt) signed via Foundry `cast`; `submit_userop` and `pq_deliver_envelope` are dry-runs unless you pass `live: true`.

[MIT](LICENSE). Agent notes: [AGENTS.md](AGENTS.md). Operator manual: [SKILL.md](SKILL.md) (in-page tab; inlined into the freeze). Deeper MCP setup: [mcp/README.md](mcp/README.md).

## Open the UI

**Deployment pending.** The PQ build below has a predicted CREATE2 address. Until the G4 broadcast and a successful `npm run pin:live` check on both chains, use `npm run dev:fork` for local testing. The previous V1 deployment is listed in the freeze history.

The canonical URL is `web3://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD` (Base chain id `:8453`).

In a normal browser:

- Ethereum: <https://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD.w3eth.io/> and <https://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD.1.w3link.io/>
- Base: <https://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD.8453.w3link.io/>

Those HTTPS links are conveniences. A gateway calls `request()` and may wrap the HTML. Verification is the `html()` keccak on the host, compared with the hash below, not whatever a gateway returns. The same Ethereum page is also at `*.eth.w3link.io`, `w3link.io/<address>:1/`, and `*.1.web3gateway.dev`.

Local playground (Anvil): `http://127.0.0.1:8765/` after the Run commands below. `onchain-ui/dist/index.html` is the same freeze and opens from disk.

## Point an agent at the MCP

Node 20+. No install step beyond the clone. Foundry `cast` is required only when signing.

```json
{
  "mcpServers": {
    "blacksmith-v1-wallet": {
      "command": "node",
      "args": ["/absolute/path/blacksmith-wallet/mcp/server.mjs"]
    }
  }
}
```

Passphrases stay in `BLACKSMITH_KEYSTORE_PASS_FILE` (mode 0600) or the macOS keychain item `blacksmith-v1-keystore` / `owner`. Do not put them in `mcp.json` or in tool arguments. Copy `mcp/policy.example.json` to `~/.blacksmith/policy.json` before a sign or a live submit. Tool list, keystore import, and policy fields are in [mcp/README.md](mcp/README.md).

Needs **Node 20+**. Freeze rebuild needs **bun 1.4.4** (`.bun-version`; other bun versions change dist bytes). Fork playground and Foundry tests also need **Foundry** (`anvil`, `forge`, `cast`): https://book.getfoundry.sh/getting-started/installation

## Run

Cold clone: install Forge std first (`onchain-ui/contracts/lib/` is gitignored). `run.mjs`, `deploy.mjs`, `deploy-cost.mjs`, and `pin-check.mjs` load a repo-root `.env` if present (they do not override vars already in the shell). The wallet page never reads `.env`. Ethereum fork pin is `ETH_RPC_URL` or `MAINNET_RPC_URL`. Base fork pin is `BASE_RPC` or `BASE_RPC_URL`. Live deploy uses `ETH_RPC` / `BASE_RPC`.

```
# From repo root. Subshell so later commands stay here.
(cd onchain-ui/contracts && forge install foundry-rs/forge-std@v1.16.2 --no-git && forge test -vv)

# Playground: Anvil on :8545, UI on :8765, seeded Kernel.
# Ethereum (default) or Base. One chain per process — stop the other first.
node onchain-ui/dev/run.mjs        # or: npm run dev:fork
node onchain-ui/dev/run.mjs base   # or: npm run dev:fork:base
# http://127.0.0.1:8765/  (both: default :8545+:8765; ETH already up → FORK_PORT=8546 ONCHAIN_UI_PORT=8766)

npm test                           # syntax + selfcheck + MCP tests + pin/deploy tests + V1 forge test
node onchain-ui/dev/sync-pins.mjs --check  # verify all 7 freeze-pin references match dist/index.html

# Post-Quantum Vault (contracts-pq, Rust signer, Lean 4 formal proofs, PQ protocol/UI/release)
(cd contracts-pq && forge install foundry-rs/forge-std@v1.16.2 --no-git && forge test -vv)
(cd signer && cargo test --workspace --locked && cargo clippy --workspace --all-targets -- -D warnings)
(cd formal && lake build && lake env lean Formal/AxiomAudit.lean)
node --test pq-protocol/test/*.test.mjs onchain-ui/dev/pq-ui.test.mjs onchain-ui/dev/pq-browser-e2e.test.mjs release/test/*.test.mjs

# Offline PQ signer CLI (`blacksmith-signer --help` / `<subcmd> --help` for flags & examples)
# Headless mode accepts --pass-file, --yes, --seed-file (mode 0600); TTY mode prompts without echo.
# Subcommands: keygen, export-seed, restore, inspect, sign (--deterministic, --new-daily-keystore / --new-recovery-keystore), verify, predict-vault, verify-descriptor, self-test, daemon, evidence

# Fork must already be up. smoke-ui wants Chrome (or CHROME).
npm run test:fork

node onchain-ui/dev/deploy-cost.mjs   # live quote using forge-script gas × both chains; may exit 1 if > $5
ETH_RPC=https://… node onchain-ui/dev/deploy.mjs              # simulate (exclusive RPC, no key)
ETH_RPC=https://… node onchain-ui/dev/deploy.mjs --broadcast --account deployer
# Base: BASE_RPC=… node onchain-ui/dev/deploy.mjs --chain base [--broadcast --account deployer]
# Never --private-key. Preflight checks chainId. Broadcast is skipped if this host already serves this keccak. Simulate still runs.
node onchain-ui/dev/pin-check.mjs     # keccak + Deploy/README/kernel pins (no broadcast)
node onchain-ui/dev/pin-check.mjs --live  # Nick/Kernel/EntryPoint + host html() keccak

# Source page needs SKILL.md at /SKILL.md. Use the playground, or open dist/index.html (manual inlined).
# python3 -m http.server -d onchain-ui 8765 does not serve repo-root SKILL.md.
```

The committed `onchain-ui/dist/index.html` **is** the freeze. `node onchain-ui/build.mjs` requires **bun 1.4.4**, writes that file, and records the keccak and the CREATE2 host in `onchain-ui/host-pin.mjs` and `Deploy.s.sol`. `npm run pin` checks they match the file. Host CREATE2 is hermetic (`bytecode_hash = "none"`).

One Anvil at a time. Ethereum and Base together only in `test:fork` smoke-ui (`:8546` + `baseRpc`).

Connect an injected wallet (EIP-6963, else `window.ethereum`). After Connect, ERC-20s come from chain `Transfer` logs (`eth_getLogs` — no indexer) unless an Alchemy API key is set (header): then the exclusive Alchemy JSON-RPC plus Portfolio (USD) and Transfers APIs are used — no SDK. Optional custom RPC is stored in `localStorage` and is the only URL used when set (no fall-through; it also wins over Alchemy so a local fork stays local). If a custom RPC is unset, a public snapshot is walked. A send is an owner transaction to `EntryPoint.handleOps`. The owner wallet needs ETH for that transaction. The Kernel needs ETH or an EntryPoint deposit for the UserOp prefund. Tokens pay neither.

## Layout

- `onchain-ui/index.html` + `wallet.css` + `app.mjs` + `kernel.mjs` + `account.mjs` + `gas.mjs` — source page (`kernel.mjs` encodes, `account.mjs` resolves, `gas.mjs` sets UserOp gas; the agent imports the same three; do not add `@zerodev/sdk`)
- `onchain-ui/dest.mjs` — dest / 7702 checks
- `onchain-ui/dist/index.html` — freeze (`SKILL.md` inlined; **10** EIP-170 chunks / **236268** B)
- `contracts-pq/` — immutable Ethereum L1 `PQVault`, `PQVaultFactory`, and pure external FIPS 205 `SLHDSASHA2128sOpt` verifier (`solc 0.8.30`, `prague`, `via_ir`)
- `pq-protocol/` — canonical `BKVLT001` / `BKVPK001` / `BKVSE001` codec, ABI encoders, and block-pinned L1 chain-evidence evaluator (with Beacon finalized checkpoint verification)
- `signer/` — independent Rust PQ keystore, offline CLI, and authenticated `127.0.0.1` loopback signer daemon (`blacksmith-signer`)
- `formal/` — machine-checked Lean 4 (`v4.36.0`) formal specification and security proof suite for `PQVault` and `PQVaultFactory` (0 `sorry`s, 0 custom axioms)
- `release/` — reproducible hash-anchored TUF PQ release manifest, offline SLH-DSA-SHA2-128s root ceremony CLI, and dual-mirror quorum verifier
- `onchain-ui/contracts/` — `AccountFactory` (permissionless Kernel 0.2.4 CREATE2) + `VersionHost` (`html()` / `request()`)
- `onchain-ui/dev/` — local fork playground (not in the freeze; serves repo-root `SKILL.md` at `/SKILL.md`)
- `mcp/` — stdio MCP for agents (V1 Kernel tools + non-custodial PQ Vault inspect/draft/explain/simulate/deliver tools; no npm dependencies; Node 20+ and Foundry `cast` to sign; not in the freeze)
- `SKILL.md` — operator manual (in-page tab; inlined into the freeze)

Unbundled `index.html` + `app.mjs` needs a static server (`file://` blocks ES modules). Open `dist/index.html` from disk if you want a single file.

## Freeze

```
keccak256(utf8(onchain-ui/dist/index.html)) = 0xe2521e29989dcfa127094ab4a4b5eeb4d390d9c4c33b981a4edd9e35f6286ea0
```

VersionHost (CREATE2, Nick factory `0x4e59b44847b379578588920cA78FbF26c0B4956C`; same address on Ethereum and Base). The value is `VERSION_HOST` in `onchain-ui/host-pin.mjs` and `Deploy.PUBLISHED_HOST`. `npm run pin` fails if they differ:

```
0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD
```

AccountFactory (same CREATE2 factory and compiler pin; no owner):

```
0xC1df2Df0C959FE14c453de649591Ac9AD6262Dbf
```

AccountFactory creation txs (Nick factory):

```
Ethereum  0xee74493a0e9e83ad497f21e1498c4f1f8c0e87ad54a8bfd4a30f39bbe2491b36
Base      0xe8407df5815934db315d75e1e70aadac1a0d6316e99f67c79c75b9659fde879b
```

Prior live V1 VersionHost creation txs (Nick factory, for `0x6d5AEFb40ea3C0Ed10895F0b861Afeb72D6077DC`). The current PQ freeze host `0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD` is pending G4 mainnet broadcast.

```
Ethereum  0x6823cb557d30ed1f14f8e818e8820655c69219688201f95c8e9b77ef9694e8a4
Base      0x4a8dc2c53d4b1c02913c54403c211a929f04a9c75df28f08587064722541db34
```

`node onchain-ui/dev/pin-check.mjs --live` reads `html()` on both chains, checks that keccak against this freeze, and exits 0 only when it prints `factory live host live` for chain 1 and 8453. Forge `broadcast/` JSON is a local operator log and is not in git.

The pin is `html()` keccak at that host, not a gateway. Open it as `web3://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD` (Base `:8453`), or in a browser at `https://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD.w3eth.io/` and `https://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD.1.w3link.io/` (Ethereum) and `https://0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD.8453.w3link.io/` (Base). Gateways call `request()` and may wrap the HTML. VersionHost capacity is 1–16 chunks. `dist/index.html` is the page those commands deploy. Changing it changes the keccak and the host address.

### Publishing a new freeze

Any edit to the page or `SKILL.md` produces a new keccak and a new VersionHost address; the old host keeps serving the old page. Rebuild with `node onchain-ui/build.mjs`, run `npm test` and `npm run pin`, update the keccak, host, and byte size in this README, then simulate and broadcast with the `deploy.mjs` wrapper in the Run section on Ethereum and Base. That wrapper is the only supported live path. `Deploy.run` refuses a wrong page hash, a non-Nick factory, a chain id other than 1 or 8453, or missing Kernel/EntryPoint. `pin-check --live` exits 1 while either chain lacks the host or the factory.

## Contributing

Issues and pull requests are welcome. Run `npm test` before opening a PR; CI also rebuilds the freeze and fails if `onchain-ui/dist/index.html` or the pins differ from what you committed, so commit the rebuilt freeze with any page change. Architecture and invariants are in [AGENTS.md](AGENTS.md). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
