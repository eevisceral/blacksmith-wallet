//! Offline CLI (`blacksmith-signer`) for Blacksmith PQ Protected Accounts (W06–W08).
//!
//! Subcommands:
//! - `keygen`      --daily-out <file> --recovery-out <file> [--pass-file <file>] [--recovery-pass-file <file>]
//!                 [--from-master-phrase <bkv1m-...>] [--print-backup] [--fast-kdf]
//! - `export-seed` --keystore <file> [--pass-file <file>]
//! - `restore`     --role <daily|recovery> --out <file> [--seed <bkv1-...>] [--pass-file <file>] [--fast-kdf]
//! - `inspect`     --file <intent-or-envelope.json> | --op-hex <0x...>
//! - `sign`        --intent-file <intent.json> --out-file <signed.json> [--pass-file <file>] [--yes]
//!                 [--daily-keystore <file>] [--recovery-keystore <file>]
//!                 [--new-daily-keystore <file>] [--new-recovery-keystore <file>]
//!                 [--recovery-pass-file <file>] [--new-daily-pass-file <file>] [--new-recovery-pass-file <file>]
//! - `verify`      --envelope-file <signed.json> [--daily-pk <0x...> | --daily-keystore <file>]
//!                 [--recovery-pk <0x...> | --recovery-keystore <file>]
//! - `daemon`      --port <u16> --origin <origin> [--pass-file <file>]
//!                 [--daily-keystore <file>] [--recovery-keystore <file>]
//!                 [--new-daily-keystore <file>] [--new-recovery-keystore <file>]
//!                 [--recovery-pass-file <file>] [--new-daily-pass-file <file>] [--new-recovery-pass-file <file>]
//! - `evidence`    --profile <profile.json> --observations <obs.json> [--now <unix_sec>] [--beacon-url <url>]

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pq_core::codec::{bytes_to_hex, hex_to_bytes, hex_to_fixed, KeyRole};
use pq_core::constants::PROTOCOL_VERSION;
use pq_core::envelope::{summarize_operation, HumanSummary, SignedEnvelope, UnsignedIntent};
use pq_daemon::{
    sign_operation_with_keyset, verify_operation_signatures, ApprovalBoundary, DaemonConfig,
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
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read approval: {e}"))?;
        if line.trim() == "APPROVE" {
            Ok(())
        } else {
            Err("operator did not approve".to_string())
        }
    }
}

/// Read a secret line from the controlling TTY with echo disabled on Unix (falls back to stdin
/// when no controlling TTY is attached, e.g. piped tests).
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
) -> Result<Passphrase, String> {
    if let Some(p) = pass_file {
        read_passphrase_file(p).map_err(|e| e.to_string())
    } else {
        prompt_passphrase(label, confirm)
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn require_flag(args: &[String], name: &str) -> Result<String, String> {
    flag_value(args, name).ok_or_else(|| format!("missing required flag {name}"))
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let daily_out = PathBuf::from(require_flag(args, "--daily-out")?);
    let recovery_out = PathBuf::from(require_flag(args, "--recovery-out")?);
    let pass_file = flag_value(args, "--pass-file").map(PathBuf::from);
    let rec_pass_file = flag_value(args, "--recovery-pass-file")
        .map(PathBuf::from)
        .or_else(|| pass_file.clone());

    let daily_pass = resolve_passphrase(pass_file.as_deref(), "Daily keystore", true)?;
    let rec_pass = if rec_pass_file.is_some() {
        resolve_passphrase(rec_pass_file.as_deref(), "Recovery keystore", true)?
    } else {
        prompt_passphrase("Recovery keystore", true)?
    };

    let kdf = if has_flag(args, "--fast-kdf") {
        KdfParams::fast_for_test()
    } else {
        KdfParams::default()
    };

    let bundle = if let Some(phrase) = flag_value(args, "--from-master-phrase") {
        derive_vault_bundle_from_master_phrase(&phrase).map_err(|e| e.to_string())?
    } else {
        generate_vault_key_bundle().map_err(|e| e.to_string())?
    };

    let daily_ks = encrypt_keystore(&bundle.daily, KeyRole::Daily, &daily_pass, kdf)
        .map_err(|e| e.to_string())?;
    let rec_ks = encrypt_keystore(&bundle.recovery, KeyRole::Recovery, &rec_pass, kdf)
        .map_err(|e| e.to_string())?;

    write_keystore_file(&daily_out, &daily_ks).map_err(|e| e.to_string())?;
    write_keystore_file(&recovery_out, &rec_ks).map_err(|e| e.to_string())?;

    if has_flag(args, "--print-backup") {
        let d_bak = export_seed_backup(&bundle.daily);
        let r_bak = export_seed_backup(&bundle.recovery);
        eprintln!("\n=== PAPER BACKUP SEEDS (WRITE OFFLINE, NEVER SHARE) ===");
        eprintln!("Daily    : {}", d_bak.expose_for_paper_backup());
        eprintln!("Recovery : {}", r_bak.expose_for_paper_backup());
    }

    let output = json!({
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
    let ks_path = PathBuf::from(require_flag(args, "--keystore")?);
    let pass_file = flag_value(args, "--pass-file").map(PathBuf::from);
    let ks = read_keystore_file(&ks_path).map_err(|e| e.to_string())?;
    let pass = resolve_passphrase(pass_file.as_deref(), &ks_path.display().to_string(), false)?;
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
    let role_str = require_flag(args, "--role")?.to_ascii_lowercase();
    let role = match role_str.as_str() {
        "daily" => KeyRole::Daily,
        "recovery" => KeyRole::Recovery,
        other => return Err(format!("invalid --role '{other}' (expected 'daily' or 'recovery')")),
    };
    let out_path = PathBuf::from(require_flag(args, "--out")?);
    let pass_file = flag_value(args, "--pass-file").map(PathBuf::from);
    let seed_str = match flag_value(args, "--seed") {
        Some(s) => s,
        None => read_secret_line("Enter paper backup seed (bkv1-...): ")?,
    };

    let kp = restore_keypair_from_seed_backup(&seed_str).map_err(|e| e.to_string())?;
    let pass = resolve_passphrase(pass_file.as_deref(), &out_path.display().to_string(), true)?;
    let kdf = if has_flag(args, "--fast-kdf") {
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
    let raw_op = if let Some(hex_str) = flag_value(args, "--op-hex") {
        hex_to_bytes(&hex_str, None).map_err(|e| e.to_string())?
    } else {
        let file = PathBuf::from(require_flag(args, "--file")?);
        let text = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
        if let Ok(env) = serde_json::from_str::<SignedEnvelope>(&text) {
            let (op_bytes, _, _, _) = env.validate().map_err(|e| e.to_string())?;
            op_bytes
        } else if let Ok(intent) = serde_json::from_str::<UnsignedIntent>(&text) {
            let (op_bytes, _, _) = intent.validate().map_err(|e| e.to_string())?;
            op_bytes
        } else {
            return Err("file is neither a valid UnsignedIntent nor SignedEnvelope JSON".into());
        }
    };

    let summary = summarize_operation(&raw_op).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    Ok(())
}

fn load_optional_key(
    ks_flag: Option<String>,
    pass_flag: Option<String>,
    fallback_pass_file: Option<&Path>,
    role_label: &str,
) -> Result<Option<pq_core::slh_dsa::Keypair>, String> {
    let Some(ks_path) = ks_flag else {
        return Ok(None);
    };
    let ks = read_keystore_file(Path::new(&ks_path)).map_err(|e| e.to_string())?;
    let explicit = pass_flag.map(PathBuf::from);
    let pass = resolve_passphrase(
        explicit.as_deref().or(fallback_pass_file),
        &format!("{role_label} ({ks_path})"),
        false,
    )?;
    let kp = decrypt_keystore(&ks, &pass).map_err(|e| e.to_string())?;
    Ok(Some(kp))
}

fn load_keyset_from_args(args: &[String]) -> Result<SignerKeySet, String> {
    let pass_file = flag_value(args, "--pass-file").map(PathBuf::from);
    Ok(SignerKeySet {
        daily: load_optional_key(
            flag_value(args, "--daily-keystore"),
            None,
            pass_file.as_deref(),
            "Daily keystore",
        )?,
        recovery: load_optional_key(
            flag_value(args, "--recovery-keystore"),
            flag_value(args, "--recovery-pass-file"),
            pass_file.as_deref(),
            "Recovery keystore",
        )?,
        new_daily: load_optional_key(
            flag_value(args, "--new-daily-keystore"),
            flag_value(args, "--new-daily-pass-file"),
            pass_file.as_deref(),
            "New Daily keystore",
        )?,
        new_recovery: load_optional_key(
            flag_value(args, "--new-recovery-keystore"),
            flag_value(args, "--new-recovery-pass-file"),
            pass_file.as_deref(),
            "New Recovery keystore",
        )?,
    })
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let intent_path = PathBuf::from(require_flag(args, "--intent-file")?);
    let out_path = PathBuf::from(require_flag(args, "--out-file")?);
    let auto_approve = has_flag(args, "--yes");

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

    let keys = load_keyset_from_args(args)?;

    let sigs = sign_operation_with_keyset(&op_bytes, &decoded.body, &keys)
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
        "summary": summary,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

fn resolve_pk(pk_flag: Option<String>, ks_flag: Option<String>) -> Result<Option<[u8; 32]>, String> {
    if let Some(hex_pk) = pk_flag {
        return Ok(Some(hex_to_fixed::<32>(&hex_pk).map_err(|e| e.to_string())?));
    }
    if let Some(ks_path) = ks_flag {
        let ks = read_keystore_file(Path::new(&ks_path)).map_err(|e| e.to_string())?;
        return Ok(Some(
            hex_to_fixed::<32>(&ks.public_key).map_err(|e| e.to_string())?,
        ));
    }
    Ok(None)
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let env_path = PathBuf::from(require_flag(args, "--envelope-file")?);
    let text = fs::read_to_string(&env_path)
        .map_err(|e| format!("read {}: {e}", env_path.display()))?;
    let envelope: SignedEnvelope =
        serde_json::from_str(&text).map_err(|e| format!("invalid envelope JSON: {e}"))?;
    let (op_bytes, decoded, op_id, sigs) = envelope.validate().map_err(|e| e.to_string())?;
    let summary = summarize_operation(&op_bytes).map_err(|e| e.to_string())?;

    let daily_pk = resolve_pk(
        flag_value(args, "--daily-pk"),
        flag_value(args, "--daily-keystore"),
    )?;
    let recovery_pk = resolve_pk(
        flag_value(args, "--recovery-pk"),
        flag_value(args, "--recovery-keystore"),
    )?;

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

fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let port: u16 = flag_value(args, "--port")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --port".to_string())?;
    let origin = require_flag(args, "--origin")?;

    let keys = load_keyset_from_args(args)?;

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
    let profile_path = PathBuf::from(require_flag(args, "--profile")?);
    let obs_path = PathBuf::from(require_flag(args, "--observations")?);
    let now: u64 = match flag_value(args, "--now") {
        Some(v) => v.parse().map_err(|_| "invalid --now".to_string())?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };

    let mut profile: ChainProfile = serde_json::from_str(
        &fs::read_to_string(&profile_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if let Some(beacon_url) = flag_value(args, "--beacon-url") {
        let cp = fetch_finalized_checkpoint(&beacon_url).map_err(|e| e.to_string())?;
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

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        return Err(
            "Usage: blacksmith-signer <keygen|export-seed|restore|inspect|sign|verify|daemon|evidence> [flags]"
                .into(),
        );
    };
    let rest = &args[1..];
    match cmd {
        "keygen" => cmd_keygen(rest),
        "export-seed" => cmd_export_seed(rest),
        "restore" => cmd_restore(rest),
        "inspect" => cmd_inspect(rest),
        "sign" => cmd_sign(rest),
        "verify" => cmd_verify(rest),
        "daemon" => cmd_daemon(rest),
        "evidence" => cmd_evidence(rest),
        other => Err(format!("unknown subcommand: {other}")),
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
