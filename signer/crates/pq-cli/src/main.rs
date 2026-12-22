//! Offline CLI (`blacksmith-signer`) for Blacksmith PQ Protected Accounts (W06–W08).
//!
//! Run `blacksmith-signer --help` or `blacksmith-signer <subcommand> --help` for full usage.

mod help;
mod self_test;
mod vault_cmd;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
#[cfg(unix)]
use std::io::BufRead;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pq_core::codec::{bytes_to_hex, hex_to_bytes, hex_to_fixed, KeyRole};
use pq_core::constants::PROTOCOL_VERSION;
use pq_core::envelope::{summarize_operation, HumanSummary, SignedEnvelope, UnsignedIntent};
use pq_daemon::{
    sign_operation_with_keyset_mode, verify_operation_signatures, ApprovalBoundary, DaemonConfig,
    LoopbackDaemon, SessionToken, SignerKeySet,
};
use pq_evidence::{fetch_finalized_checkpoint, ChainEvidenceEvaluator, ChainProfile, RpcObservation};
use pq_keystore::{
    decrypt_keystore, derive_vault_bundle_from_master_phrase, encrypt_keystore, export_seed_backup,
    generate_vault_key_bundle, read_keystore_file, read_passphrase_file,
    restore_keypair_from_seed_backup, write_keystore_file, KdfParams, Passphrase,
};
use serde_json::json;

fn print_human_summary(correlation_id: &str, summary: &HumanSummary) {
    eprintln!("\n=== BLACKSMITH PQ SIGNER APPROVAL REQUEST ===");
    eprintln!("Correlation ID : {correlation_id}");
    eprintln!("Operation ID   : {}", summary.operation_id);
    eprintln!("Operation Kind : {}", summary.op_kind);
    eprintln!("Summary        : {}", summary.summary_line);
    eprintln!("Authority      : {}", summary.required_authority);
    eprintln!("Vault          : {}", summary.vault_checksum);
    eprintln!("Chain ID       : {}", summary.chain_id);
    eprintln!("Epoch / Seq    : {} / {}", summary.key_epoch, summary.sequence);
    eprintln!(
        "Valid Window   : {} .. {} ({}s)",
        summary.valid_from, summary.valid_until, summary.validity_window_sec
    );
    if let Some(total) = &summary.total_eth {
        eprintln!("Total ETH      : {total} ETH");
    }
    for leg in &summary.legs {
        eprintln!(
            "  Leg {}: {} -> {} ETH ({} wei)",
            leg.index, leg.recipient_checksum, leg.amount_eth, leg.amount_wei
        );
    }
    if let Some(mask) = summary.change_mask {
        eprintln!("Change Mask    : {mask}");
    }
    if let Some(fp) = &summary.new_daily_pk_fingerprint {
        eprintln!("New Daily PK   : fp {fp}");
    }
    if let Some(fp) = &summary.new_recovery_pk_fingerprint {
        eprintln!("New Recovery PK: fp {fp}");
    }
    if let Some(pid) = &summary.pending_id {
        eprintln!("Pending ID     : {pid}");
    }
}

struct TerminalApprover;

impl ApprovalBoundary for TerminalApprover {
    fn approve(&self, correlation_id: &str, summary: &HumanSummary) -> Result<(), String> {
        print_human_summary(correlation_id, summary);
        eprint!("Type APPROVE to sign: ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        let bytes = io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read approval: {e}"))?;
        if line.trim() == "APPROVE" {
            Ok(())
        } else if bytes == 0 && !io::stdin().is_terminal() {
            Err(
                "non-interactive stdin without --yes; inspect the summary above and re-run with --yes \
                 (e.g. blacksmith-signer sign --intent-file intent.json --out-file signed.json \
                 --daily-keystore daily.json --pass-file pass.txt --yes)"
                    .to_string(),
            )
        } else {
            Err("operator did not approve".to_string())
        }
    }
}

/// Read a secret line from the controlling TTY with echo disabled on Unix.
/// Callers must check `io::stdin().is_terminal()` before invoking this so headless runs fail fast.
fn read_secret_line(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();

    #[cfg(unix)]
    {
        use std::process::{Command, Stdio};
        if let Ok(tty_file) = fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
            let set_echo = |enable: bool| {
                let flag = if enable { "echo" } else { "-echo" };
                if let Ok(stdin_tty) = fs::File::open("/dev/tty") {
                    let _ = Command::new("stty")
                        .arg(flag)
                        .stdin(Stdio::from(stdin_tty))
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            };
            set_echo(false);
            let mut reader = io::BufReader::new(tty_file);
            let mut line = String::new();
            let read_res = reader.read_line(&mut line);
            set_echo(true);
            eprintln!();
            read_res.map_err(|e| format!("failed to read secret from /dev/tty: {e}"))?;
            return Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string());
        }
    }

    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read secret from stdin: {e}"))?;
    eprintln!();
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn read_secret_file(path: &Path, label: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{label} {} has insecure permissions {:04o} (expected 0600; run `chmod 600 {}`)",
                path.display(),
                mode,
                path.display()
            ));
        }
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed.is_empty() {
        return Err(format!("{label} {} is empty", path.display()));
    }
    Ok(trimmed)
}

fn prompt_passphrase(label: &str, confirm: bool) -> Result<Passphrase, String> {
    let first = read_secret_line(&format!("Enter passphrase for {label}: "))?;
    if confirm {
        let second = read_secret_line(&format!("Confirm passphrase for {label}: "))?;
        if first != second {
            return Err("passphrases did not match".into());
        }
    }
    Passphrase::new(first).map_err(|e| e.to_string())
}

fn resolve_passphrase(
    pass_file: Option<&Path>,
    label: &str,
    confirm: bool,
    example: &str,
) -> Result<Passphrase, String> {
    if let Some(p) = pass_file {
        read_passphrase_file(p).map_err(|e| e.to_string())
    } else if !io::stdin().is_terminal() {
        Err(format!(
            "missing --pass-file for {label} in non-interactive mode (no TTY attached); \
             pass --pass-file <mode-0600-file> (e.g. {example})"
        ))
    } else {
        prompt_passphrase(label, confirm)
    }
}

pub(crate) struct ParsedFlags {
    values: BTreeMap<String, String>,
    bools: BTreeSet<String>,
}

impl ParsedFlags {
    pub(crate) fn parse(
        subcmd: &str,
        args: &[String],
        value_flags: &[&str],
        bool_flags: &[&str],
    ) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut bools = BTreeSet::new();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if let Some((flag, val)) = arg.split_once('=') {
                if value_flags.contains(&flag) {
                    values.insert(flag.to_string(), val.to_string());
                    i += 1;
                    continue;
                }
                return Err(format!(
                    "unknown flag '{flag}' for '{subcmd}' (run `blacksmith-signer {subcmd} --help`)"
                ));
            }
            if bool_flags.contains(&arg.as_str()) {
                bools.insert(arg.clone());
                i += 1;
                continue;
            }
            if value_flags.contains(&arg.as_str()) {
                if i + 1 >= args.len() {
                    return Err(format!(
                        "flag '{arg}' requires a value (run `blacksmith-signer {subcmd} --help`)"
                    ));
                }
                values.insert(arg.clone(), args[i + 1].clone());
                i += 2;
                continue;
            }
            return Err(format!(
                "unknown argument '{arg}' for '{subcmd}' (run `blacksmith-signer {subcmd} --help`)"
            ));
        }
        Ok(Self { values, bools })
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(|s| s.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.bools.contains(name)
    }

    pub(crate) fn require(&self, subcmd: &str, name: &str, example: &str) -> Result<String, String> {
        self.get(name).map(str::to_string).ok_or_else(|| {
            format!(
                "missing required flag {name} for '{subcmd}' (e.g. {example}; run `blacksmith-signer {subcmd} --help`)"
            )
        })
    }
}

pub(crate) fn wants_help(args: &[String]) -> bool {
    args.iter().any(|a| a == "--help" || a == "-h")
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::KEYGEN_HELP);
        return Ok(());
    }
    const EXAMPLE: &str =
        "blacksmith-signer keygen --daily-out daily.json --recovery-out recovery.json --pass-file pass.txt";
    let flags = ParsedFlags::parse(
        "keygen",
        args,
        &[
            "--daily-out",
            "--recovery-out",
            "--pass-file",
            "--recovery-pass-file",
            "--from-master-phrase",
        ],
        &["--print-backup", "--fast-kdf", "--force"],
    )?;

    let daily_out = PathBuf::from(flags.require("keygen", "--daily-out", EXAMPLE)?);
    let recovery_out = PathBuf::from(flags.require("keygen", "--recovery-out", EXAMPLE)?);
    if daily_out == recovery_out {
        return Err(format!(
            "--daily-out and --recovery-out must be distinct paths (both were '{}')",
            daily_out.display()
        ));
    }

    let force = flags.has("--force");
    if !force {
        for p in [&daily_out, &recovery_out] {
            if p.exists() {
                return Err(format!(
                    "refusing to overwrite existing keystore '{}' (pass --force to overwrite)",
                    p.display()
                ));
            }
        }
    }

    let pass_file = flags.get("--pass-file").map(PathBuf::from);
    let rec_pass_file = flags
        .get("--recovery-pass-file")
        .map(PathBuf::from)
        .or_else(|| pass_file.clone());

    let daily_pass = resolve_passphrase(pass_file.as_deref(), "Daily keystore", true, EXAMPLE)?;
    let rec_pass = resolve_passphrase(
        rec_pass_file.as_deref(),
        "Recovery keystore",
        true,
        EXAMPLE,
    )?;

    let kdf = if flags.has("--fast-kdf") {
        KdfParams::fast_for_test()
    } else {
        KdfParams::default()
    };

    let bundle = if let Some(phrase) = flags.get("--from-master-phrase") {
        derive_vault_bundle_from_master_phrase(phrase).map_err(|e| e.to_string())?
    } else {
        generate_vault_key_bundle().map_err(|e| e.to_string())?
    };

    let daily_ks = encrypt_keystore(&bundle.daily, KeyRole::Daily, &daily_pass, kdf)
        .map_err(|e| e.to_string())?;
    let rec_ks = encrypt_keystore(&bundle.recovery, KeyRole::Recovery, &rec_pass, kdf)
        .map_err(|e| e.to_string())?;

    write_keystore_file(&daily_out, &daily_ks).map_err(|e| e.to_string())?;
    write_keystore_file(&recovery_out, &rec_ks).map_err(|e| e.to_string())?;

    if flags.has("--print-backup") {
        let d_bak = export_seed_backup(&bundle.daily);
        let r_bak = export_seed_backup(&bundle.recovery);
        eprintln!("\n=== PAPER BACKUP SEEDS (WRITE OFFLINE, NEVER SHARE) ===");
        eprintln!("Daily    : {}", d_bak.expose_for_paper_backup());
        eprintln!("Recovery : {}", r_bak.expose_for_paper_backup());
    }

    let output = json!({
        "status": "generated",
        "protocol": PROTOCOL_VERSION,
        "daily": {
            "path": daily_out,
            "publicKey": daily_ks.public_key,
            "fingerprint": daily_ks.fingerprint,
        },
        "recovery": {
            "path": recovery_out,
            "publicKey": rec_ks.public_key,
            "fingerprint": rec_ks.fingerprint,
        }
    });
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
    Ok(())
}

fn cmd_export_seed(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::EXPORT_SEED_HELP);
        return Ok(());
    }
    const EXAMPLE: &str = "blacksmith-signer export-seed --keystore daily.json --pass-file pass.txt";
    let flags = ParsedFlags::parse("export-seed", args, &["--keystore", "--pass-file"], &[])?;

    let ks_path = PathBuf::from(flags.require("export-seed", "--keystore", EXAMPLE)?);
    let pass_file = flags.get("--pass-file").map(PathBuf::from);
    let ks = read_keystore_file(&ks_path).map_err(|e| e.to_string())?;
    let pass = resolve_passphrase(
        pass_file.as_deref(),
        &ks_path.display().to_string(),
        false,
        EXAMPLE,
    )?;
    let kp = decrypt_keystore(&ks, &pass).map_err(|e| e.to_string())?;
    let backup = export_seed_backup(&kp);

    let out = json!({
        "protocol": PROTOCOL_VERSION,
        "role": ks.role,
        "publicKey": ks.public_key,
        "fingerprint": ks.fingerprint,
        "paperBackupSeed": backup.expose_for_paper_backup(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

fn cmd_restore(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::RESTORE_HELP);
        return Ok(());
    }
    const EXAMPLE: &str =
        "blacksmith-signer restore --role daily --out daily.json --seed-file daily.seed --pass-file pass.txt";
    let flags = ParsedFlags::parse(
        "restore",
        args,
        &["--role", "--out", "--seed", "--seed-file", "--pass-file"],
        &["--fast-kdf", "--force"],
    )?;

    let role_str = flags
        .require("restore", "--role", EXAMPLE)?
        .to_ascii_lowercase();
    let role = match role_str.as_str() {
        "daily" => KeyRole::Daily,
        "recovery" => KeyRole::Recovery,
        other => return Err(format!("invalid --role '{other}' (expected 'daily' or 'recovery')")),
    };
    let out_path = PathBuf::from(flags.require("restore", "--out", EXAMPLE)?);
    let pass_file = flags.get("--pass-file").map(PathBuf::from);
    let force = flags.has("--force");

    let seed_str = match (flags.get("--seed"), flags.get("--seed-file")) {
        (Some(_), Some(_)) => {
            return Err("pass either --seed or --seed-file, not both".into());
        }
        (Some(s), None) => s.to_string(),
        (None, Some(path)) => read_secret_file(Path::new(path), "seed file")?,
        (None, None) => {
            if !io::stdin().is_terminal() {
                return Err(format!(
                    "missing --seed or --seed-file in non-interactive mode (no TTY attached); \
                     pass --seed-file <mode-0600-file> (e.g. {EXAMPLE})"
                ));
            }
            read_secret_line("Enter paper backup seed (bkv1-...): ")?
        }
    };

    let kp = restore_keypair_from_seed_backup(&seed_str).map_err(|e| e.to_string())?;
    let expected_pk_hex = bytes_to_hex(&kp.pk.0);

    if out_path.exists() && !force {
        if let Ok(existing) = read_keystore_file(&out_path) {
            if existing.role == role && existing.public_key.eq_ignore_ascii_case(&expected_pk_hex) {
                let out = json!({
                    "status": "already_restored",
                    "protocol": PROTOCOL_VERSION,
                    "role": existing.role,
                    "path": out_path,
                    "publicKey": existing.public_key,
                    "fingerprint": existing.fingerprint,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
                return Ok(());
            }
        }
        return Err(format!(
            "refusing to overwrite existing keystore '{}' with a different key (pass --force to overwrite)",
            out_path.display()
        ));
    }

    let pass = resolve_passphrase(
        pass_file.as_deref(),
        &out_path.display().to_string(),
        true,
        EXAMPLE,
    )?;
    let kdf = if flags.has("--fast-kdf") {
        KdfParams::fast_for_test()
    } else {
        KdfParams::default()
    };
    let ks = encrypt_keystore(&kp, role, &pass, kdf).map_err(|e| e.to_string())?;
    write_keystore_file(&out_path, &ks).map_err(|e| e.to_string())?;

    let out = json!({
        "status": "restored",
        "protocol": PROTOCOL_VERSION,
        "role": role,
        "path": out_path,
        "publicKey": ks.public_key,
        "fingerprint": ks.fingerprint,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::INSPECT_HELP);
        return Ok(());
    }
    let flags = ParsedFlags::parse("inspect", args, &["--file", "--op-hex"], &[])?;

    let raw_op = match (flags.get("--file"), flags.get("--op-hex")) {
        (Some(_), Some(_)) => {
            return Err("pass either --file or --op-hex, not both".into());
        }
        (None, Some(hex_str)) => hex_to_bytes(hex_str, None).map_err(|e| e.to_string())?,
        (Some(file_str), None) => {
            let file = PathBuf::from(file_str);
            let text =
                fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
            if let Ok(env) = serde_json::from_str::<SignedEnvelope>(&text) {
                let (op_bytes, _, _, _) = env.validate().map_err(|e| e.to_string())?;
                op_bytes
            } else if let Ok(intent) = serde_json::from_str::<UnsignedIntent>(&text) {
                let (op_bytes, _, _) = intent.validate().map_err(|e| e.to_string())?;
                op_bytes
            } else {
                return Err(
                    "file is neither a valid UnsignedIntent nor SignedEnvelope JSON".into(),
                );
            }
        }
        (None, None) => {
            return Err(
                "missing required input: pass --file <intent-or-envelope.json> or --op-hex <0x...> \
                 (e.g. blacksmith-signer inspect --file pay.intent.json; run `blacksmith-signer inspect --help`)"
                    .into(),
            );
        }
    };

    let summary = summarize_operation(&raw_op).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    Ok(())
}

fn load_optional_key(
    ks_flag: Option<&str>,
    pass_flag: Option<&str>,
    fallback_pass_file: Option<&Path>,
    role_label: &str,
    example: &str,
) -> Result<Option<pq_core::slh_dsa::Keypair>, String> {
    let Some(ks_path) = ks_flag else {
        return Ok(None);
    };
    let ks = read_keystore_file(Path::new(ks_path)).map_err(|e| e.to_string())?;
    let explicit = pass_flag.map(PathBuf::from);
    let pass = resolve_passphrase(
        explicit.as_deref().or(fallback_pass_file),
        &format!("{role_label} ({ks_path})"),
        false,
        example,
    )?;
    let kp = decrypt_keystore(&ks, &pass).map_err(|e| e.to_string())?;
    Ok(Some(kp))
}

fn load_keyset_from_flags(flags: &ParsedFlags, example: &str) -> Result<SignerKeySet, String> {
    let pass_file = flags.get("--pass-file").map(PathBuf::from);
    Ok(SignerKeySet {
        daily: load_optional_key(
            flags.get("--daily-keystore"),
            None,
            pass_file.as_deref(),
            "Daily keystore",
            example,
        )?,
        recovery: load_optional_key(
            flags.get("--recovery-keystore"),
            flags.get("--recovery-pass-file"),
            pass_file.as_deref(),
            "Recovery keystore",
            example,
        )?,
        new_daily: load_optional_key(
            flags.get("--new-daily-keystore"),
            flags.get("--new-daily-pass-file"),
            pass_file.as_deref(),
            "New Daily keystore",
            example,
        )?,
        new_recovery: load_optional_key(
            flags.get("--new-recovery-keystore"),
            flags.get("--new-recovery-pass-file"),
            pass_file.as_deref(),
            "New Recovery keystore",
            example,
        )?,
    })
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::SIGN_HELP);
        return Ok(());
    }
    const EXAMPLE: &str = "blacksmith-signer sign --intent-file pay.intent.json --out-file pay.signed.json --daily-keystore daily.json --pass-file pass.txt --yes";
    let flags = ParsedFlags::parse(
        "sign",
        args,
        &[
            "--intent-file",
            "--out-file",
            "--daily-keystore",
            "--recovery-keystore",
            "--new-daily-keystore",
            "--new-recovery-keystore",
            "--pass-file",
            "--recovery-pass-file",
            "--new-daily-pass-file",
            "--new-recovery-pass-file",
        ],
        &["--yes", "--deterministic"],
    )?;

    let intent_path = PathBuf::from(flags.require("sign", "--intent-file", EXAMPLE)?);
    let out_path = PathBuf::from(flags.require("sign", "--out-file", EXAMPLE)?);
    let auto_approve = flags.has("--yes");
    let deterministic = flags.has("--deterministic");

    let text = fs::read_to_string(&intent_path)
        .map_err(|e| format!("read {}: {e}", intent_path.display()))?;
    let intent: UnsignedIntent =
        serde_json::from_str(&text).map_err(|e| format!("invalid intent JSON: {e}"))?;
    let (op_bytes, decoded, op_id) = intent.validate().map_err(|e| e.to_string())?;
    let summary = summarize_operation(&op_bytes).map_err(|e| e.to_string())?;

    // Mandatory HumanSummary + explicit APPROVE confirmation (no blind signing)
    if !auto_approve {
        TerminalApprover.approve("offline-cli", &summary)?;
    }

    let keys = load_keyset_from_flags(&flags, EXAMPLE)?;

    let sigs = sign_operation_with_keyset_mode(&op_bytes, &decoded.body, &keys, deterministic)
        .map_err(|(code, msg)| format!("{code}: {msg}"))?;

    let envelope = SignedEnvelope {
        version: PROTOCOL_VERSION.to_string(),
        operation_id: bytes_to_hex(&op_id),
        op_hex: bytes_to_hex(&op_bytes),
        signatures: sigs.iter().map(|s| bytes_to_hex(s)).collect(),
    };
    envelope.validate().map_err(|e| e.to_string())?;

    let json_bytes = serde_json::to_vec_pretty(&envelope).map_err(|e| e.to_string())?;
    fs::write(&out_path, [json_bytes, b"\n".to_vec()].concat())
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;

    let out = json!({
        "status": "signed",
        "outFile": out_path,
        "operationId": envelope.operation_id,
        "signatureCount": envelope.signatures.len(),
        "deterministic": deterministic,
        "summary": summary,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

fn resolve_pk(pk_flag: Option<&str>, ks_flag: Option<&str>) -> Result<Option<[u8; 32]>, String> {
    if let Some(hex_pk) = pk_flag {
        return Ok(Some(hex_to_fixed::<32>(hex_pk).map_err(|e| e.to_string())?));
    }
    if let Some(ks_path) = ks_flag {
        let ks = read_keystore_file(Path::new(ks_path)).map_err(|e| e.to_string())?;
        return Ok(Some(
            hex_to_fixed::<32>(&ks.public_key).map_err(|e| e.to_string())?,
        ));
    }
    Ok(None)
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::VERIFY_HELP);
        return Ok(());
    }
    const EXAMPLE: &str =
        "blacksmith-signer verify --envelope-file pay.signed.json --daily-keystore daily.json";
    let flags = ParsedFlags::parse(
        "verify",
        args,
        &[
            "--envelope-file",
            "--daily-pk",
            "--daily-keystore",
            "--recovery-pk",
            "--recovery-keystore",
        ],
        &[],
    )?;

    let env_path = PathBuf::from(flags.require("verify", "--envelope-file", EXAMPLE)?);
    let text = fs::read_to_string(&env_path)
        .map_err(|e| format!("read {}: {e}", env_path.display()))?;
    let envelope: SignedEnvelope =
        serde_json::from_str(&text).map_err(|e| format!("invalid envelope JSON: {e}"))?;
    let (op_bytes, decoded, op_id, sigs) = envelope.validate().map_err(|e| e.to_string())?;
    let summary = summarize_operation(&op_bytes).map_err(|e| e.to_string())?;

    let daily_pk = resolve_pk(flags.get("--daily-pk"), flags.get("--daily-keystore"))?;
    let recovery_pk = resolve_pk(flags.get("--recovery-pk"), flags.get("--recovery-keystore"))?;

    let (valid, reason) = verify_operation_signatures(
        &op_bytes,
        &decoded.body,
        &sigs,
        daily_pk.as_ref(),
        recovery_pk.as_ref(),
    );

    let out = json!({
        "valid": valid,
        "operationId": bytes_to_hex(&op_id),
        "reason": reason,
        "summary": summary,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    if valid {
        Ok(())
    } else {
        Err(reason.unwrap_or_else(|| "signature verification failed".into()))
    }
}

fn cmd_self_test(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::SELF_TEST_HELP);
        return Ok(());
    }
    let _flags = ParsedFlags::parse("self-test", args, &[], &[])?;
    let report = self_test::execute_self_test()?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

fn cmd_daemon(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::DAEMON_HELP);
        return Ok(());
    }
    const EXAMPLE: &str = "blacksmith-signer daemon --port 8766 --origin http://127.0.0.1:8765 --daily-keystore daily.json --pass-file pass.txt";
    let flags = ParsedFlags::parse(
        "daemon",
        args,
        &[
            "--port",
            "--origin",
            "--daily-keystore",
            "--recovery-keystore",
            "--new-daily-keystore",
            "--new-recovery-keystore",
            "--pass-file",
            "--recovery-pass-file",
            "--new-daily-pass-file",
            "--new-recovery-pass-file",
        ],
        &[],
    )?;

    let port: u16 = flags
        .get("--port")
        .unwrap_or("0")
        .parse()
        .map_err(|_| "invalid --port (expected 0..65535)".to_string())?;
    let origin = flags.require("daemon", "--origin", EXAMPLE)?;

    let keys = load_keyset_from_flags(&flags, EXAMPLE)?;

    let token = SessionToken::generate()?;
    let cfg = DaemonConfig::localhost(port, vec![origin], token.clone());
    let daemon = LoopbackDaemon::bind(cfg, keys, Arc::new(TerminalApprover))?;
    let bound = daemon.local_addr();

    let banner = json!({
        "status": "listening",
        "addr": bound.to_string(),
        "bearerToken": token.expose_for_session_setup(),
    });
    println!("{}", serde_json::to_string_pretty(&banner).unwrap());
    let _ = io::stdout().flush();
    daemon.serve_forever()
}

fn cmd_evidence(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::EVIDENCE_HELP);
        return Ok(());
    }
    const EXAMPLE: &str =
        "blacksmith-signer evidence --profile profile.json --observations obs.json";
    let flags = ParsedFlags::parse(
        "evidence",
        args,
        &["--profile", "--observations", "--now", "--beacon-url"],
        &[],
    )?;

    let profile_path = PathBuf::from(flags.require("evidence", "--profile", EXAMPLE)?);
    let obs_path = PathBuf::from(flags.require("evidence", "--observations", EXAMPLE)?);
    let now: u64 = match flags.get("--now") {
        Some(v) => v
            .parse()
            .map_err(|_| "invalid --now (expected Unix timestamp in seconds)".to_string())?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };

    let mut profile: ChainProfile = serde_json::from_str(
        &fs::read_to_string(&profile_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if let Some(beacon_url) = flags.get("--beacon-url") {
        let cp = fetch_finalized_checkpoint(beacon_url).map_err(|e| e.to_string())?;
        profile.consensus_checkpoint = Some(cp);
    }
    let observations: Vec<RpcObservation> = serde_json::from_str(
        &fs::read_to_string(&obs_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let mut eval = ChainEvidenceEvaluator::new(profile);
    let report = eval.evaluate(&observations, &[], now);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

fn cmd_help(args: &[String]) -> Result<(), String> {
    if let Some(sub) = args.first() {
        if let Some(text) = help::subcommand_help(sub) {
            print!("{text}");
            Ok(())
        } else {
            Err(format!(
                "unknown subcommand '{sub}' (run `blacksmith-signer --help` for available subcommands)"
            ))
        }
    } else {
        print!("{}", help::TOP_HELP);
        Ok(())
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprint!("{}", help::TOP_HELP);
        return Err("missing subcommand".into());
    };
    let rest = &args[1..];
    match cmd {
        "--help" | "-h" => {
            print!("{}", help::TOP_HELP);
            Ok(())
        }
        "--version" | "-V" => {
            println!("blacksmith-signer {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" => cmd_help(rest),
        "keygen" => cmd_keygen(rest),
        "export-seed" => cmd_export_seed(rest),
        "restore" => cmd_restore(rest),
        "inspect" => cmd_inspect(rest),
        "sign" => cmd_sign(rest),
        "verify" => cmd_verify(rest),
        "predict-vault" => vault_cmd::cmd_predict_vault(rest),
        "verify-descriptor" => vault_cmd::cmd_verify_descriptor(rest),
        "self-test" => cmd_self_test(rest),
        "daemon" => cmd_daemon(rest),
        "evidence" => cmd_evidence(rest),
        other => Err(format!(
            "unknown subcommand '{other}' (run `blacksmith-signer --help` for available subcommands)"
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
