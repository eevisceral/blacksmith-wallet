//! Focused `--help` text and copy-pasteable examples for `blacksmith-signer`.

pub const TOP_HELP: &str = "\
blacksmith-signer - Offline Post-Quantum (SLH-DSA-SHA2-128s) signer for Blacksmith PQVault

Usage:
  blacksmith-signer <subcommand> [flags]
  blacksmith-signer help [subcommand]
  blacksmith-signer --help | -h | --version | -V

Subcommands:
  keygen            Generate encrypted Daily and Recovery SLH-DSA-SHA2-128s keystores
  export-seed       Export a checksummed paper backup seed (bkv1-...) from a keystore
  restore           Restore an encrypted keystore deterministically from a paper backup seed
  inspect           Decode an UnsignedIntent, SignedEnvelope, or raw BKVLT001 op hex
  sign              Approve and sign an UnsignedIntent into a SignedEnvelope JSON file
  verify            Verify SLH-DSA-SHA2-128s signatures on a SignedEnvelope JSON file
  predict-vault     Deterministically compute the CREATE2 PQVault address offline
  verify-descriptor Recompute and verify AccountDescriptor.vault against local keys
  self-test         Run offline NIST ACVP FIPS 205 KATs and keystore/seed round-trip checks
  daemon            Run the authenticated 127.0.0.1 loopback signer daemon for the UI
  evidence          Evaluate block-pinned L1 chain evidence from RPC observations

Run `blacksmith-signer <subcommand> --help` for flags, JSON output schema, and examples.
All subcommands emit machine-readable JSON on stdout and diagnostics/prompts on stderr.
Headless/agent runs should pass `--pass-file <mode-0600-file>` (and `--yes` for `sign`).
";

pub const KEYGEN_HELP: &str = "\
blacksmith-signer keygen - Generate encrypted Daily and Recovery PQ keystores

Usage:
  blacksmith-signer keygen --daily-out <file> --recovery-out <file> [flags]

Required flags:
  --daily-out <file>              Output path for the encrypted Daily keystore (mode 0600)
  --recovery-out <file>           Output path for the encrypted Recovery keystore (mode 0600)

Optional flags:
  --pass-file <file>              Mode-0600 passphrase file (required when non-interactive)
  --recovery-pass-file <file>     Separate mode-0600 passphrase file for Recovery keystore
  --from-master-phrase <bkv1m-..> Deterministically derive both keys from a master phrase
  --print-backup                  Print paper backup seeds (bkv1-...) to stderr
  --fast-kdf                      Use fast Argon2id parameters (tests/dev only)
  --force                         Overwrite existing keystore files at output paths
  -h, --help                      Show this help

Output (stdout JSON):
  { status, protocol, daily: { path, publicKey, fingerprint }, recovery: { path, publicKey, fingerprint } }

Examples:
  # Headless / agent keygen using a mode-0600 passphrase file
  blacksmith-signer keygen --daily-out daily.json --recovery-out recovery.json --pass-file pass.txt

  # Interactive TTY keygen with separate recovery passphrase and paper backup output
  blacksmith-signer keygen --daily-out daily.json --recovery-out recovery.json --print-backup
";

pub const EXPORT_SEED_HELP: &str = "\
blacksmith-signer export-seed - Export checksummed paper backup seed from a keystore

Usage:
  blacksmith-signer export-seed --keystore <file> [--pass-file <file>]

Required flags:
  --keystore <file>   Path to an encrypted mode-0600 PQ keystore

Optional flags:
  --pass-file <file>  Mode-0600 passphrase file (required when non-interactive)
  -h, --help          Show this help

Output (stdout JSON):
  { protocol, role, publicKey, fingerprint, paperBackupSeed }

Examples:
  # Headless export with a passphrase file
  blacksmith-signer export-seed --keystore daily.json --pass-file pass.txt

  # Interactive TTY export (prompts for passphrase without echo)
  blacksmith-signer export-seed --keystore daily.json
";

pub const RESTORE_HELP: &str = "\
blacksmith-signer restore - Restore a keystore deterministically from a paper backup seed

Usage:
  blacksmith-signer restore --role <daily|recovery> --out <file> [flags]

Required flags:
  --role <daily|recovery>  Key role to bind in the restored keystore
  --out <file>             Output path for the restored keystore (mode 0600)

Optional flags:
  --seed-file <file>       Read paper backup seed (bkv1-...) from a mode-0600 file (recommended)
  --seed <bkv1-...>        Paper backup seed string (required unless --seed-file or TTY)
  --pass-file <file>       Mode-0600 passphrase file (required when non-interactive)
  --fast-kdf               Use fast Argon2id parameters (tests/dev only)
  --force                  Overwrite an existing keystore even if its key differs
  -h, --help               Show this help

Idempotency:
  If --out already exists with the exact same role and public key, succeeds with
  status \"already_restored\" without rewriting. If a different key exists, refuses unless --force.

Output (stdout JSON):
  { status, protocol, role, path, publicKey, fingerprint }

Examples:
  # Headless restore from a mode-0600 seed file and passphrase file
  blacksmith-signer restore --role daily --out daily.json --seed-file daily.seed --pass-file pass.txt

  # Interactive TTY restore (prompts for seed and passphrase without echo)
  blacksmith-signer restore --role recovery --out recovery.json
";

pub const INSPECT_HELP: &str = "\
blacksmith-signer inspect - Decode a BKVLT001 intent, signed envelope, or raw op hex

Usage:
  blacksmith-signer inspect --file <intent-or-envelope.json>
  blacksmith-signer inspect --op-hex <0x...>

Required flags (provide exactly one):
  --file <path>      Path to an UnsignedIntent or SignedEnvelope JSON file
  --op-hex <0x...>   Raw canonical BKVLT001 operation bytes in 0x-prefixed hex

Optional flags:
  -h, --help         Show this help

Output (stdout JSON):
  HumanSummary { operationId, opKind, summaryLine, requiredAuthority, vaultChecksum, chainId, ... }

Examples:
  # Inspect an UnsignedIntent or SignedEnvelope JSON file
  blacksmith-signer inspect --file pay.intent.json

  # Inspect raw BKVLT001 operation hex directly
  blacksmith-signer inspect --op-hex 0x424b564c54303031...
";

pub const SIGN_HELP: &str = "\
blacksmith-signer sign - Approve and sign an UnsignedIntent into a SignedEnvelope

Usage:
  blacksmith-signer sign --intent-file <intent.json> --out-file <signed.json> [keystores & flags]

Required flags:
  --intent-file <file>             UnsignedIntent JSON file to sign
  --out-file <file>                Destination path for the SignedEnvelope JSON file

Keystore flags (supply the key(s) required by the operation kind):
  --daily-keystore <file>          Current Daily keystore (PAY, VOID, ROTATE)
  --recovery-keystore <file>       Current Recovery keystore (ROTATE, START_RECOVERY, CANCEL_RECOVERY)
  --new-daily-keystore <file>      Replacement Daily keystore (ROTATE daily/both, START_RECOVERY)
  --new-recovery-keystore <file>   Replacement Recovery keystore (ROTATE recovery/both, START_RECOVERY)

Passphrase & approval flags:
  --pass-file <file>               Shared mode-0600 passphrase file (required when non-interactive)
  --recovery-pass-file <file>      Override passphrase file for --recovery-keystore
  --new-daily-pass-file <file>     Override passphrase file for --new-daily-keystore
  --new-recovery-pass-file <file>  Override passphrase file for --new-recovery-keystore
  --yes                            Approve headlessly without interactive `APPROVE` prompt
  --deterministic                  Use FIPS 205 deterministic signing (opt_rand = pkSeed) instead of
                                   hedged OS-CSPRNG signing, enabling two-build exfiltration checks
  -h, --help                       Show this help

Output (stdout JSON):
  { status, outFile, operationId, signatureCount, deterministic, summary }

Examples:
  # Headless PAY signing (default hedged OS-CSPRNG mode)
  blacksmith-signer sign --intent-file pay.intent.json --out-file pay.signed.json \\
    --daily-keystore daily.json --pass-file pass.txt --yes

  # Deterministic signing for two-build / two-machine exfiltration cross-check
  blacksmith-signer sign --intent-file pay.intent.json --out-file pay.det.json \\
    --daily-keystore daily.json --pass-file pass.txt --deterministic --yes

  # Interactive ROTATE (both keys) with explicit terminal APPROVE confirmation
  blacksmith-signer sign --intent-file rotate.intent.json --out-file rotate.signed.json \\
    --daily-keystore daily.json --recovery-keystore recovery.json \\
    --new-daily-keystore daily2.json --new-recovery-keystore recovery2.json
";

pub const VERIFY_HELP: &str = "\
blacksmith-signer verify - Verify SLH-DSA-SHA2-128s signatures on a SignedEnvelope

Usage:
  blacksmith-signer verify --envelope-file <signed.json> [public key flags]

Required flags:
  --envelope-file <file>       SignedEnvelope JSON file to verify

Public key flags (supply the current key(s) required by the operation kind):
  --daily-keystore <file>      Read Daily public key from an encrypted keystore (no passphrase needed)
  --daily-pk <0x...>           32-byte Daily public key in 0x-prefixed hex
  --recovery-keystore <file>   Read Recovery public key from an encrypted keystore (no passphrase needed)
  --recovery-pk <0x...>        32-byte Recovery public key in 0x-prefixed hex

Optional flags:
  -h, --help                   Show this help

Output (stdout JSON):
  { valid, operationId, reason, summary } (exits 0 when valid, 1 when invalid)

Examples:
  # Verify a signed PAY envelope using the Daily keystore
  blacksmith-signer verify --envelope-file pay.signed.json --daily-keystore daily.json

  # Verify a signed ROTATE envelope using raw 32-byte public keys
  blacksmith-signer verify --envelope-file rotate.signed.json --daily-pk 0x... --recovery-pk 0x...
";

pub const DAEMON_HELP: &str = "\
blacksmith-signer daemon - Run the authenticated 127.0.0.1 loopback signer daemon

Usage:
  blacksmith-signer daemon --origin <origin> [flags]

Required flags:
  --origin <origin>                Exact allowed browser Origin (e.g. http://127.0.0.1:8765)

Optional flags:
  --port <u16>                     Loopback TCP port (default: 0 = OS-assigned ephemeral port)
  --daily-keystore <file>          Current Daily keystore to unlock for signing
  --recovery-keystore <file>       Current Recovery keystore to unlock for signing
  --new-daily-keystore <file>      Replacement Daily keystore (for ROTATE / START_RECOVERY)
  --new-recovery-keystore <file>   Replacement Recovery keystore (for ROTATE / START_RECOVERY)
  --pass-file <file>               Shared mode-0600 passphrase file (required when non-interactive)
  --recovery-pass-file <file>      Override passphrase file for --recovery-keystore
  --new-daily-pass-file <file>     Override passphrase file for --new-daily-keystore
  --new-recovery-pass-file <file>  Override passphrase file for --new-recovery-keystore
  -h, --help                       Show this help

Output (stdout JSON startup banner):
  { status: \"listening\", addr: \"127.0.0.1:<port>\", bearerToken: \"...\" }

Examples:
  # Start loopback daemon for local fork UI with Daily keystore
  blacksmith-signer daemon --port 8766 --origin http://127.0.0.1:8765 \\
    --daily-keystore daily.json --pass-file pass.txt
";

pub const EVIDENCE_HELP: &str = "\
blacksmith-signer evidence - Evaluate block-pinned L1 chain evidence from RPC observations

Usage:
  blacksmith-signer evidence --profile <profile.json> --observations <obs.json> [flags]

Required flags:
  --profile <file>        ChainProfile JSON file (chainId, genesisHash, expectedCodeHash, ...)
  --observations <file>   JSON array of RpcObservation records

Optional flags:
  --now <unix_sec>        Override current Unix timestamp in seconds (default: system clock)
  --beacon-url <url>      Fetch finalized Beacon checkpoint from a consensus REST endpoint
  -h, --help              Show this help

Output (stdout JSON):
  ChainEvidenceReport { state, reason, pinnedBlock, ... }

Examples:
  # Evaluate recorded RPC observations at a deterministic timestamp
  blacksmith-signer evidence --profile profile.json --observations obs.json --now 1800000000

  # Evaluate observations with a live Beacon finalized checkpoint
  blacksmith-signer evidence --profile profile.json --observations obs.json \\
    --beacon-url https://ethereum-beacon-api.publicnode.com
";

pub const PREDICT_VAULT_HELP: &str = "\
blacksmith-signer predict-vault - Deterministically compute the CREATE2 PQVault address offline

Usage:
  blacksmith-signer predict-vault (--daily-keystore <file> | --daily-pk <0x...>) \\
    (--recovery-keystore <file> | --recovery-pk <0x...>) [flags]

Required flags (provide one Daily key and one Recovery key):
  --daily-keystore <file>      Read Daily public key from an encrypted keystore (no passphrase needed)
  --daily-pk <0x...>           32-byte Daily public key in 0x-prefixed hex
  --recovery-keystore <file>   Read Recovery public key from an encrypted keystore (no passphrase needed)
  --recovery-pk <0x...>        32-byte Recovery public key in 0x-prefixed hex

Optional flags:
  --factory <0x...>            PQVaultFactory address (default: first-release L1 factory)
  --verifier <0x...>           SLH-DSA verifier address (default: first-release L1 verifier)
  --profile-id <0x...>         32-byte profileId (default: first-release L1 profileId)
  --salt <0x...>               32-byte CREATE2 salt (default: 0x00..00)
  --expected-vault <0x...>     Fail closed (exit 1) if predicted address does not match
  -h, --help                   Show this help

Output (stdout JSON):
  { protocol, vault, vaultChecksum, factory, verifier, profileId, salt, dailyPk, dailyFingerprint,
    recoveryPk, recoveryFingerprint, initCodeHash, matched }

Examples:
  # Predict CREATE2 vault address from local keystores (zero network, no passphrase needed)
  blacksmith-signer predict-vault --daily-keystore daily.json --recovery-keystore recovery.json

  # Predict with explicit factory, verifier, salt, and fail-closed address check
  blacksmith-signer predict-vault --factory 0x725b30b24daf3ad845470f522199ccb4a25481dc \\
    --verifier 0x9f88421d5c60bd27ecc3f57d26bc5e3543e5816c \\
    --daily-keystore daily.json --recovery-keystore recovery.json \\
    --salt 0x0000000000000000000000000000000000000000000000000000000000000000 \\
    --expected-vault 0x...
";

pub const VERIFY_DESCRIPTOR_HELP: &str = "\
blacksmith-signer verify-descriptor - Recompute and verify AccountDescriptor.vault offline

Usage:
  blacksmith-signer verify-descriptor --descriptor-file <descriptor.json> \\
    (--daily-keystore <file> | --daily-pk <0x...>) \\
    (--recovery-keystore <file> | --recovery-pk <0x...>)

Required flags:
  --descriptor-file <file>     AccountDescriptor JSON file exported from the UI or operator
  --daily-keystore <file>      Read Daily public key from an encrypted keystore (or pass --daily-pk)
  --daily-pk <0x...>           32-byte Daily public key in 0x-prefixed hex
  --recovery-keystore <file>   Read Recovery public key from an encrypted keystore (or pass --recovery-pk)
  --recovery-pk <0x...>        32-byte Recovery public key in 0x-prefixed hex

Optional flags:
  -h, --help                   Show this help

Output (stdout JSON):
  { valid, protocol, vault, predictedVault, factory, verifier, profileId, salt,
    dailyFingerprint, recoveryFingerprint, reason } (exits 0 when valid, 1 on mismatch)

Examples:
  # Verify an AccountDescriptor against local Daily and Recovery keystores before funding
  blacksmith-signer verify-descriptor --descriptor-file vault.descriptor.json \\
    --daily-keystore daily.json --recovery-keystore recovery.json
";

pub const SELF_TEST_HELP: &str = "\
blacksmith-signer self-test - Offline NIST ACVP FIPS 205 KAT & keystore/seed verification

Usage:
  blacksmith-signer self-test [flags]

Optional flags:
  -h, --help   Show this help

What it verifies (zero network access, never touches user keystores):
  1. Embedded NIST ACVP FIPS 205 SLH-DSA-SHA2-128s keyGen, sigGen, and sigVer KATs
  2. Paper seed backup (bkv1-...) export, deterministic restore, and typo-checksum rejection
  3. Master phrase (bkv1m-...) deterministic dual-key derivation and checksum rejection
  4. Encrypted keystore Argon2id + XChaCha20-Poly1305 round-trip and wrong-passphrase rejection
  5. Offline CREATE2 PQVault address prediction determinism

Output (stdout JSON):
  { status, protocol, offline, checks: { nistAcvpKeyGen, nistAcvpSigGen, nistAcvpSigVer,
    seedBackupRoundTrip, masterPhraseRoundTrip, keystoreEncryptDecrypt, create2PredictVault } }

Examples:
  # Run offline conformance self-test before generating production vault keys
  blacksmith-signer self-test
";

pub fn subcommand_help(cmd: &str) -> Option<&'static str> {
    match cmd {
        "keygen" => Some(KEYGEN_HELP),
        "export-seed" => Some(EXPORT_SEED_HELP),
        "restore" => Some(RESTORE_HELP),
        "inspect" => Some(INSPECT_HELP),
        "sign" => Some(SIGN_HELP),
        "verify" => Some(VERIFY_HELP),
        "predict-vault" => Some(PREDICT_VAULT_HELP),
        "verify-descriptor" => Some(VERIFY_DESCRIPTOR_HELP),
        "self-test" => Some(SELF_TEST_HELP),
        "daemon" => Some(DAEMON_HELP),
        "evidence" => Some(EVIDENCE_HELP),
        _ => None,
    }
}
