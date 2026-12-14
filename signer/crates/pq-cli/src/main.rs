//! Offline CLI (`blacksmith-signer`) for Blacksmith PQ Protected Accounts (W06–W08).
//!
//! Subcommands:
//! - `keygen`   --daily-out <file> --recovery-out <file> --pass-file <file> [--recovery-pass-file <file>] [--fast-kdf]
//! - `inspect`  --file <intent-or-envelope.json> | --op-hex <0x...>
//! - `sign`     --intent-file <intent.json> --out-file <signed.json> --pass-file <file>
//!              [--daily-keystore <file>] [--recovery-keystore <file>]
//!              [--new-daily-keystore <file>] [--new-recovery-keystore <file>]
//!              [--recovery-pass-file <file>] [--new-daily-pass-file <file>] [--new-recovery-pass-file <file>]
//! - `verify`   --envelope-file <signed.json> [--daily-pk <0x...> | --daily-keystore <file>]
//!              [--recovery-pk <0x...> | --recovery-keystore <file>]
//! - `daemon`   --port <u16> --origin <origin> --daily-keystore <file> --pass-file <file>
//!              [--recovery-keystore <file>] [--recovery-pass-file <file>]
//! - `evidence` --profile <profile.json> --observations <obs.json> [--now <unix_sec>] [--beacon-url <url>]

use std::env;
use std::fs;
use std::io::{self, Write};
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
    decrypt_keystore, encrypt_keystore, generate_vault_key_bundle, read_keystore_file,
    read_passphrase_file, write_keystore_file, KdfParams,
};
use serde_json::json;

struct TerminalApprover;

impl ApprovalBoundary for TerminalApprover {
    fn approve(&self, correlation_id: &str, summary: &HumanSummary) -> Result<(), String> {
        eprintln!("\n=== BLACKSMITH PQ SIGNER APPROVAL REQUEST ===");
        eprintln!("Correlation ID : {correlation_id}");
        eprintln!("Operation ID   : {}", summary.operation_id);
        eprintln!("Summary        : {}", summary.summary_line);
        eprintln!("Vault          : {}", summary.vault_checksum);
        eprintln!("Chain ID       : {}", summary.chain_id);
        eprintln!("Epoch / Seq    : {} / {}", summary.key_epoch, summary.sequence);
        eprintln!(
            "Valid Window   : {} .. {} ({}s)",
            summary.valid_from, summary.valid_until, summary.validity_window_sec
        );
        for leg in &summary.legs {
            eprintln!(
                "  Leg {}: {} -> {} ETH ({} wei)",
                leg.index, leg.recipient_checksum, leg.amount_eth, leg.amount_wei
            );
        }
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
    let pass_file = PathBuf::from(require_flag(args, "--pass-file")?);
    let rec_pass_file = flag_value(args, "--recovery-pass-file")
        .map(PathBuf::from)
        .unwrap_or_else(|| pass_file.clone());

    let daily_pass = read_passphrase_file(&pass_file).map_err(|e| e.to_string())?;
    let rec_pass = read_passphrase_file(&rec_pass_file).map_err(|e| e.to_string())?;
    let kdf = if has_flag(args, "--fast-kdf") {
        KdfParams::fast_for_test()
    } else {
        KdfParams::default()
    };

    let bundle = generate_vault_key_bundle().map_err(|e| e.to_string())?;
    let daily_ks =
        encrypt_keystore(&bundle.daily, KeyRole::Daily, &daily_pass, kdf).map_err(|e| e.to_string())?;
    let rec_ks = encrypt_keystore(&bundle.recovery, KeyRole::Recovery, &rec_pass, kdf)
        .map_err(|e| e.to_string())?;

    write_keystore_file(&daily_out, &daily_ks).map_err(|e| e.to_string())?;
    write_keystore_file(&recovery_out, &rec_ks).map_err(|e| e.to_string())?;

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
    fallback_pass: &Path,
) -> Result<Option<pq_core::slh_dsa::Keypair>, String> {
    let Some(ks_path) = ks_flag else {
        return Ok(None);
    };
    let ks = read_keystore_file(Path::new(&ks_path)).map_err(|e| e.to_string())?;
    let p_path = pass_flag
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback_pass.to_path_buf());
    let pass = read_passphrase_file(&p_path).map_err(|e| e.to_string())?;
    let kp = decrypt_keystore(&ks, &pass).map_err(|e| e.to_string())?;
    Ok(Some(kp))
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let intent_path = PathBuf::from(require_flag(args, "--intent-file")?);
    let out_path = PathBuf::from(require_flag(args, "--out-file")?);
    let pass_file = PathBuf::from(require_flag(args, "--pass-file")?);

    let text = fs::read_to_string(&intent_path)
        .map_err(|e| format!("read {}: {e}", intent_path.display()))?;
    let intent: UnsignedIntent =
        serde_json::from_str(&text).map_err(|e| format!("invalid intent JSON: {e}"))?;
    let (op_bytes, decoded, op_id) = intent.validate().map_err(|e| e.to_string())?;
    let summary = summarize_operation(&op_bytes).map_err(|e| e.to_string())?;

    let keys = SignerKeySet {
        daily: load_optional_key(flag_value(args, "--daily-keystore"), None, &pass_file)?,
        recovery: load_optional_key(
            flag_value(args, "--recovery-keystore"),
            flag_value(args, "--recovery-pass-file"),
            &pass_file,
        )?,
        new_daily: load_optional_key(
            flag_value(args, "--new-daily-keystore"),
            flag_value(args, "--new-daily-pass-file"),
            &pass_file,
        )?,
        new_recovery: load_optional_key(
            flag_value(args, "--new-recovery-keystore"),
            flag_value(args, "--new-recovery-pass-file"),
            &pass_file,
        )?,
    };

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
    let pass_file = PathBuf::from(require_flag(args, "--pass-file")?);

    let keys = SignerKeySet {
        daily: load_optional_key(flag_value(args, "--daily-keystore"), None, &pass_file)?,
        recovery: load_optional_key(
            flag_value(args, "--recovery-keystore"),
            flag_value(args, "--recovery-pass-file"),
            &pass_file,
        )?,
        new_daily: None,
        new_recovery: None,
    };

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
        return Err("Usage: blacksmith-signer <keygen|inspect|sign|verify|daemon|evidence> [flags]".into());
    };
    let rest = &args[1..];
    match cmd {
        "keygen" => cmd_keygen(rest),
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
