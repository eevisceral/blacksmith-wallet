use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use pq_core::codec::{
    bytes_to_hex, compute_pending_id, derive_first_release_profile_id, encode_operation,
    hex_to_fixed, parse_u256_be, ChangeMask, Operation, OperationBody, PayLeg,
};
use pq_core::constants::PROTOCOL_VERSION;
use pq_core::envelope::UnsignedIntent;
use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_blacksmith-signer")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("blacksmith-signer-cli-{tag}-{nanos}"));
    fs::create_dir_all(&d).unwrap();
    d
}

fn write_pass_file(path: &PathBuf, pass: &str) {
    fs::write(path, format!("{pass}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn run_cli(args: &[&str]) -> Value {
    let out = Command::new(bin()).args(args).output().unwrap();
    if !out.status.success() {
        panic!(
            "CLI failed {:?}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    serde_json::from_slice(&out.stdout).expect("CLI stdout is valid JSON")
}

#[test]
fn cli_full_offline_lifecycle_all_five_operations() {
    let dir = temp_dir("lifecycle");
    let pass = dir.join("pass.txt");
    write_pass_file(&pass, "offline-test-passphrase-2026");

    let daily1 = dir.join("daily1.json");
    let rec1 = dir.join("recovery1.json");
    let daily2 = dir.join("daily2.json");
    let rec2 = dir.join("recovery2.json");

    // 1. Keygen two independent vault keypairs (old + new for rotate/recovery)
    let kg1 = run_cli(&[
        "keygen",
        "--daily-out",
        daily1.to_str().unwrap(),
        "--recovery-out",
        rec1.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);
    let kg2 = run_cli(&[
        "keygen",
        "--daily-out",
        daily2.to_str().unwrap(),
        "--recovery-out",
        rec2.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);

    let new_daily_pk = hex_to_fixed::<32>(kg2["daily"]["publicKey"].as_str().unwrap()).unwrap();
    let new_rec_pk = hex_to_fixed::<32>(kg2["recovery"]["publicKey"].as_str().unwrap()).unwrap();
    assert_ne!(
        kg1["daily"]["publicKey"].as_str().unwrap(),
        kg1["recovery"]["publicKey"].as_str().unwrap()
    );

    let profile_id = derive_first_release_profile_id();
    let vault = [0x11u8; 20];

    // Helper to write UnsignedIntent file
    let write_intent = |name: &str, op: &Operation| -> PathBuf {
        let raw = encode_operation(op).unwrap();
        let intent = UnsignedIntent {
            version: PROTOCOL_VERSION.to_string(),
            operation_id: None,
            op_hex: bytes_to_hex(&raw),
            created_at: 1_800_000_000,
        };
        let p = dir.join(format!("{name}.intent.json"));
        fs::write(&p, serde_json::to_vec_pretty(&intent).unwrap()).unwrap();
        p
    };

    // 2. PAY: inspect -> sign -> verify
    let pay_op = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_000_900,
        body: OperationBody::Pay {
            legs: vec![PayLeg {
                recipient: [0x33u8; 20],
                amount: parse_u256_be("250000000000000000").unwrap(),
            }],
        },
    };
    let pay_intent = write_intent("pay", &pay_op);
    let pay_summary = run_cli(&["inspect", "--file", pay_intent.to_str().unwrap()]);
    assert_eq!(pay_summary["opKind"], "PAY");
    assert_eq!(pay_summary["totalEth"], "0.25");

    let pay_signed = dir.join("pay.signed.json");
    // Without --yes and without APPROVE on stdin, sign must refuse (no blind signing)
    let declined = Command::new(bin())
        .args([
            "sign",
            "--intent-file",
            pay_intent.to_str().unwrap(),
            "--out-file",
            pay_signed.to_str().unwrap(),
            "--daily-keystore",
            daily1.to_str().unwrap(),
            "--pass-file",
            pass.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!declined.status.success(), "sign must refuse without APPROVE or --yes");
    assert!(
        String::from_utf8_lossy(&declined.stderr).contains("BLACKSMITH PQ SIGNER APPROVAL REQUEST"),
        "sign must display HumanSummary before refusing"
    );

    run_cli(&[
        "sign",
        "--intent-file",
        pay_intent.to_str().unwrap(),
        "--out-file",
        pay_signed.to_str().unwrap(),
        "--daily-keystore",
        daily1.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--yes",
    ]);
    let pay_ver = run_cli(&[
        "verify",
        "--envelope-file",
        pay_signed.to_str().unwrap(),
        "--daily-keystore",
        daily1.to_str().unwrap(),
    ]);
    assert_eq!(pay_ver["valid"], true);

    // 3. VOID: sign -> verify
    let void_op = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_000_900,
        body: OperationBody::Void,
    };
    let void_intent = write_intent("void", &void_op);
    let void_signed = dir.join("void.signed.json");
    run_cli(&[
        "sign",
        "--intent-file",
        void_intent.to_str().unwrap(),
        "--out-file",
        void_signed.to_str().unwrap(),
        "--daily-keystore",
        daily1.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--yes",
    ]);
    let void_ver = run_cli(&[
        "verify",
        "--envelope-file",
        void_signed.to_str().unwrap(),
        "--daily-keystore",
        daily1.to_str().unwrap(),
    ]);
    assert_eq!(void_ver["valid"], true);

    // 4. START_RECOVERY (3 signatures): sign -> verify
    let start_op = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_086_400,
        body: OperationBody::StartRecovery {
            new_daily_pk,
            new_recovery_pk: new_rec_pk,
        },
    };
    let start_raw = encode_operation(&start_op).unwrap();
    let pending_id = compute_pending_id(&vault, 1, 0, &start_raw).unwrap();
    let start_intent = write_intent("start_rec", &start_op);
    let start_signed = dir.join("start_rec.signed.json");
    let start_sign_out = run_cli(&[
        "sign",
        "--intent-file",
        start_intent.to_str().unwrap(),
        "--out-file",
        start_signed.to_str().unwrap(),
        "--recovery-keystore",
        rec1.to_str().unwrap(),
        "--new-daily-keystore",
        daily2.to_str().unwrap(),
        "--new-recovery-keystore",
        rec2.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(start_sign_out["signatureCount"], 3);
    let start_ver = run_cli(&[
        "verify",
        "--envelope-file",
        start_signed.to_str().unwrap(),
        "--recovery-keystore",
        rec1.to_str().unwrap(),
    ]);
    assert_eq!(start_ver["valid"], true);

    // 5. CANCEL_RECOVERY (1 signature): sign -> verify
    let cancel_op = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 1,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_086_400,
        body: OperationBody::CancelRecovery { pending_id },
    };
    let cancel_intent = write_intent("cancel_rec", &cancel_op);
    let cancel_signed = dir.join("cancel_rec.signed.json");
    run_cli(&[
        "sign",
        "--intent-file",
        cancel_intent.to_str().unwrap(),
        "--out-file",
        cancel_signed.to_str().unwrap(),
        "--recovery-keystore",
        rec1.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--yes",
    ]);
    let cancel_ver = run_cli(&[
        "verify",
        "--envelope-file",
        cancel_signed.to_str().unwrap(),
        "--recovery-keystore",
        rec1.to_str().unwrap(),
    ]);
    assert_eq!(cancel_ver["valid"], true);

    // 6. ROTATE both keys (4 signatures): sign -> verify
    let rotate_op = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_086_400,
        body: OperationBody::Rotate {
            change_mask: ChangeMask::Both,
            new_daily_pk,
            new_recovery_pk: new_rec_pk,
        },
    };
    let rotate_intent = write_intent("rotate", &rotate_op);
    let rotate_signed = dir.join("rotate.signed.json");
    let rotate_sign_out = run_cli(&[
        "sign",
        "--intent-file",
        rotate_intent.to_str().unwrap(),
        "--out-file",
        rotate_signed.to_str().unwrap(),
        "--daily-keystore",
        daily1.to_str().unwrap(),
        "--recovery-keystore",
        rec1.to_str().unwrap(),
        "--new-daily-keystore",
        daily2.to_str().unwrap(),
        "--new-recovery-keystore",
        rec2.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(rotate_sign_out["signatureCount"], 4);
    let rotate_ver = run_cli(&[
        "verify",
        "--envelope-file",
        rotate_signed.to_str().unwrap(),
        "--daily-keystore",
        daily1.to_str().unwrap(),
        "--recovery-keystore",
        rec1.to_str().unwrap(),
    ]);
    assert_eq!(rotate_ver["valid"], true);

    // 7. Paper seed backup export + deterministic restore round-trip
    let exported = run_cli(&[
        "export-seed",
        "--keystore",
        daily1.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
    ]);
    let seed = exported["paperBackupSeed"].as_str().unwrap();
    assert!(seed.starts_with("bkv1-"));

    let restored_path = dir.join("daily1.restored.json");
    let paper = dir.join("paper.seed");
    write_pass_file(&paper, seed);
    let restored = run_cli(&[
        "restore",
        "--role",
        "daily",
        "--out",
        restored_path.to_str().unwrap(),
        "--seed-file",
        paper.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);
    assert_eq!(restored["publicKey"], kg1["daily"]["publicKey"]);
    assert_eq!(restored["fingerprint"], kg1["daily"]["fingerprint"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_help_version_and_subcommand_examples() {
    for flag in ["--help", "-h", "help"] {
        let out = Command::new(bin()).arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag} must exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Usage:"), "{flag} missing Usage");
        assert!(stdout.contains("Subcommands:"), "{flag} missing Subcommands");
    }

    for flag in ["--version", "-V"] {
        let out = Command::new(bin()).arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag} must exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with("blacksmith-signer "), "{flag} output: {stdout}");
    }

    for sub in [
        "keygen",
        "export-seed",
        "restore",
        "inspect",
        "sign",
        "verify",
        "predict-vault",
        "verify-descriptor",
        "self-test",
        "daemon",
        "evidence",
    ] {
        for args in [vec![sub, "--help"], vec![sub, "-h"], vec!["help", sub]] {
            let out = Command::new(bin()).args(&args).output().unwrap();
            assert!(out.status.success(), "{args:?} must exit 0");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("Usage:"), "{args:?} missing Usage");
            assert!(stdout.contains("Examples:"), "{args:?} missing Examples");
        }
    }
}

#[test]
fn cli_non_interactive_fail_fast_idempotency_and_flag_validation() {
    let dir = temp_dir("ergonomics");
    let pass = dir.join("pass.txt");
    write_pass_file(&pass, "ergonomics-passphrase-2026");

    let daily = dir.join("daily.json");
    let recovery = dir.join("recovery.json");

    // 1. Unknown flag must fail fast with actionable --help pointer
    let bad_flag = Command::new(bin())
        .args(["keygen", "--passfile", pass.to_str().unwrap()])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!bad_flag.status.success());
    let bad_err = String::from_utf8_lossy(&bad_flag.stderr);
    assert!(bad_err.contains("unknown argument '--passfile'"), "stderr: {bad_err}");
    assert!(bad_err.contains("blacksmith-signer keygen --help"), "stderr: {bad_err}");

    // 2. Non-interactive keygen without --pass-file must fail fast with actionable example
    let no_pass = Command::new(bin())
        .args([
            "keygen",
            "--daily-out",
            daily.to_str().unwrap(),
            "--recovery-out",
            recovery.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!no_pass.status.success());
    let no_pass_err = String::from_utf8_lossy(&no_pass.stderr);
    assert!(no_pass_err.contains("non-interactive"), "stderr: {no_pass_err}");
    assert!(no_pass_err.contains("--pass-file"), "stderr: {no_pass_err}");

    // 3. Keygen with --flag=value syntax succeeds and emits status: generated
    let kg = run_cli(&[
        "keygen",
        &format!("--daily-out={}", daily.display()),
        &format!("--recovery-out={}", recovery.display()),
        &format!("--pass-file={}", pass.display()),
        "--fast-kdf",
    ]);
    assert_eq!(kg["status"], "generated");

    // 4. Keygen refuses to overwrite existing keystores unless --force is passed
    let overwrite_refused = Command::new(bin())
        .args([
            "keygen",
            "--daily-out",
            daily.to_str().unwrap(),
            "--recovery-out",
            recovery.to_str().unwrap(),
            "--pass-file",
            pass.to_str().unwrap(),
            "--fast-kdf",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!overwrite_refused.status.success());
    assert!(
        String::from_utf8_lossy(&overwrite_refused.stderr).contains("--force"),
        "overwrite refusal must mention --force"
    );

    // 5. Export seed to mode-0600 file and test restore --seed-file + safe idempotency
    let exported = run_cli(&[
        "export-seed",
        "--keystore",
        daily.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
    ]);
    let seed_file = dir.join("daily.seed");
    write_pass_file(&seed_file, exported["paperBackupSeed"].as_str().unwrap());

    // Non-interactive restore without --seed / --seed-file fails fast
    let restore_no_seed = Command::new(bin())
        .args([
            "restore",
            "--role",
            "daily",
            "--out",
            dir.join("restored.json").to_str().unwrap(),
            "--pass-file",
            pass.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!restore_no_seed.status.success());
    assert!(
        String::from_utf8_lossy(&restore_no_seed.stderr).contains("--seed-file"),
        "restore missing seed error must mention --seed-file"
    );

    // First restore creates the file
    let restored_path = dir.join("restored.json");
    let r1 = run_cli(&[
        "restore",
        "--role",
        "daily",
        "--out",
        restored_path.to_str().unwrap(),
        "--seed-file",
        seed_file.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);
    assert_eq!(r1["status"], "restored");
    assert_eq!(r1["publicKey"], kg["daily"]["publicKey"]);

    // Second restore with the same seed and path is safely idempotent
    let r2 = run_cli(&[
        "restore",
        "--role",
        "daily",
        "--out",
        restored_path.to_str().unwrap(),
        "--seed-file",
        seed_file.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);
    assert_eq!(r2["status"], "already_restored");
    assert_eq!(r2["publicKey"], kg["daily"]["publicKey"]);

    // Restore of a different key (recovery) to the same path refuses without --force
    let rec_exported = run_cli(&[
        "export-seed",
        "--keystore",
        recovery.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
    ]);
    let recovery_paper = dir.join("recovery.seed");
    write_pass_file(&recovery_paper, rec_exported["paperBackupSeed"].as_str().unwrap());
    let mismatch = Command::new(bin())
        .args([
            "restore",
            "--role",
            "daily",
            "--out",
            restored_path.to_str().unwrap(),
            "--seed-file",
            recovery_paper.to_str().unwrap(),
            "--pass-file",
            pass.to_str().unwrap(),
            "--fast-kdf",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("--force"),
        "restore mismatch must suggest --force"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_predict_vault_verify_descriptor_and_offline_self_test() {
    let dir = temp_dir("vault-verify");
    let pass = dir.join("pass.txt");
    write_pass_file(&pass, "vault-verify-passphrase-2026");

    let daily = dir.join("daily.json");
    let recovery = dir.join("recovery.json");
    let attacker_rec = dir.join("attacker_rec.json");
    let attacker_daily = dir.join("attacker_daily.json");

    let _kg = run_cli(&[
        "keygen",
        "--daily-out",
        daily.to_str().unwrap(),
        "--recovery-out",
        recovery.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);
    let _kg_attacker = run_cli(&[
        "keygen",
        "--daily-out",
        attacker_daily.to_str().unwrap(),
        "--recovery-out",
        attacker_rec.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);

    let salt = "0x000000000000000000000000000000000000000000000000000000000000002a";
    let predicted = run_cli(&[
        "predict-vault",
        "--daily-keystore",
        daily.to_str().unwrap(),
        "--recovery-keystore",
        recovery.to_str().unwrap(),
        "--salt",
        salt,
    ]);
    let vault_addr = predicted["vault"].as_str().unwrap();
    assert_eq!(vault_addr.len(), 42);

    // Matching --expected-vault succeeds
    let matched = run_cli(&[
        "predict-vault",
        "--daily-keystore",
        daily.to_str().unwrap(),
        "--recovery-keystore",
        recovery.to_str().unwrap(),
        "--salt",
        salt,
        "--expected-vault",
        vault_addr,
    ]);
    assert_eq!(matched["matched"], true);

    // Substituted recovery key must fail --expected-vault closed
    let mismatch = Command::new(bin())
        .args([
            "predict-vault",
            "--daily-keystore",
            daily.to_str().unwrap(),
            "--recovery-keystore",
            attacker_rec.to_str().unwrap(),
            "--salt",
            salt,
            "--expected-vault",
            vault_addr,
        ])
        .output()
        .unwrap();
    assert!(!mismatch.status.success(), "substituted recovery key must fail --expected-vault");

    // AccountDescriptor verification passes for honest descriptor
    let desc_path = dir.join("vault.descriptor.json");
    let desc = serde_json::json!({
        "version": PROTOCOL_VERSION,
        "chainId": 1,
        "vault": vault_addr,
        "factory": predicted["factory"],
        "verifier": predicted["verifier"],
        "profileId": predicted["profileId"],
        "salt": salt,
    });
    fs::write(&desc_path, serde_json::to_vec_pretty(&desc).unwrap()).unwrap();

    let verified = run_cli(&[
        "verify-descriptor",
        "--descriptor-file",
        desc_path.to_str().unwrap(),
        "--daily-keystore",
        daily.to_str().unwrap(),
        "--recovery-keystore",
        recovery.to_str().unwrap(),
    ]);
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["predictedVault"], vault_addr);

    // AccountDescriptor verification fails closed if recovery key does not match descriptor vault
    let bad_desc = Command::new(bin())
        .args([
            "verify-descriptor",
            "--descriptor-file",
            desc_path.to_str().unwrap(),
            "--daily-keystore",
            daily.to_str().unwrap(),
            "--recovery-keystore",
            attacker_rec.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_desc.status.success(), "verify-descriptor must fail on recovery key substitution");
    let bad_json: Value = serde_json::from_slice(&bad_desc.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);

    // Offline self-test passes with structured JSON report
    let st = run_cli(&["self-test"]);
    assert_eq!(st["status"], "ok");
    assert_eq!(st["offline"], true);
    assert_eq!(st["checks"]["nistAcvpKeyGen"]["passed"], true);
    assert_eq!(st["checks"]["nistAcvpSigGen"]["passed"], true);
    assert_eq!(st["checks"]["nistAcvpSigVer"]["passed"], true);
    assert_eq!(st["checks"]["seedBackupRoundTrip"]["passed"], true);
    assert_eq!(st["checks"]["masterPhraseRoundTrip"]["passed"], true);
    assert_eq!(st["checks"]["keystoreEncryptDecrypt"]["passed"], true);
    assert_eq!(st["checks"]["create2PredictVault"]["passed"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sign_deterministic_produces_identical_signatures_for_exfiltration_check() {
    let dir = temp_dir("deterministic");
    let pass = dir.join("pass.txt");
    write_pass_file(&pass, "deterministic-passphrase-2026");

    let daily = dir.join("daily.json");
    let recovery = dir.join("recovery.json");
    run_cli(&[
        "keygen",
        "--daily-out",
        daily.to_str().unwrap(),
        "--recovery-out",
        recovery.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--fast-kdf",
    ]);

    let op = Operation {
        chain_id: 1,
        vault: [0x22u8; 20],
        profile_id: derive_first_release_profile_id(),
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_000_900,
        body: OperationBody::Pay {
            legs: vec![PayLeg {
                recipient: [0x44u8; 20],
                amount: parse_u256_be("100000000000000000").unwrap(),
            }],
        },
    };
    let intent_path = dir.join("pay.intent.json");
    let intent = UnsignedIntent {
        version: PROTOCOL_VERSION.to_string(),
        operation_id: None,
        op_hex: bytes_to_hex(&encode_operation(&op).unwrap()),
        created_at: 1_800_000_000,
    };
    fs::write(&intent_path, serde_json::to_vec_pretty(&intent).unwrap()).unwrap();

    let det1_path = dir.join("det1.signed.json");
    let det2_path = dir.join("det2.signed.json");
    let hedged_path = dir.join("hedged.signed.json");

    let r1 = run_cli(&[
        "sign",
        "--intent-file",
        intent_path.to_str().unwrap(),
        "--out-file",
        det1_path.to_str().unwrap(),
        "--daily-keystore",
        daily.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--deterministic",
        "--yes",
    ]);
    let r2 = run_cli(&[
        "sign",
        "--intent-file",
        intent_path.to_str().unwrap(),
        "--out-file",
        det2_path.to_str().unwrap(),
        "--daily-keystore",
        daily.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--deterministic",
        "--yes",
    ]);
    let rh = run_cli(&[
        "sign",
        "--intent-file",
        intent_path.to_str().unwrap(),
        "--out-file",
        hedged_path.to_str().unwrap(),
        "--daily-keystore",
        daily.to_str().unwrap(),
        "--pass-file",
        pass.to_str().unwrap(),
        "--yes",
    ]);

    assert_eq!(r1["deterministic"], true);
    assert_eq!(r2["deterministic"], true);
    assert_eq!(rh["deterministic"], false);

    let env1: Value = serde_json::from_str(&fs::read_to_string(&det1_path).unwrap()).unwrap();
    let env2: Value = serde_json::from_str(&fs::read_to_string(&det2_path).unwrap()).unwrap();
    let envh: Value = serde_json::from_str(&fs::read_to_string(&hedged_path).unwrap()).unwrap();

    assert_eq!(
        env1["signatures"], env2["signatures"],
        "two --deterministic runs must produce bit-for-bit identical signatures"
    );
    assert_ne!(
        env1["signatures"], envh["signatures"],
        "default hedged signing must differ from deterministic signing"
    );

    let v1 = run_cli(&[
        "verify",
        "--envelope-file",
        det1_path.to_str().unwrap(),
        "--daily-keystore",
        daily.to_str().unwrap(),
    ]);
    assert_eq!(v1["valid"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn recovery_input_must_use_a_protected_channel() {
    for (cmd, flag) in [("restore", "--seed"), ("keygen", "--from-master-phrase")] {
        let result = Command::new(bin()).args([cmd, flag, "unused-test-marker"]).output().unwrap();
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains(flag));
        assert!(!error.contains("unused-test-marker"));
    }
}
