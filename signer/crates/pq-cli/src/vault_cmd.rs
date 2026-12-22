//! Offline CREATE2 vault address prediction and AccountDescriptor verification commands.

use std::fs;
use std::path::{Path, PathBuf};

use pq_core::codec::{
    bytes_to_hex, checksum_address, compute_key_fingerprint, derive_first_release_profile_id,
    hex_to_fixed,
};
use pq_core::constants::PROTOCOL_VERSION;
use pq_core::create2::{
    first_release_factory_bytes, first_release_verifier_bytes, predict_vault_address,
};
use pq_keystore::read_keystore_file;
use serde_json::json;

use crate::{help, wants_help, ParsedFlags};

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

pub fn cmd_predict_vault(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::PREDICT_VAULT_HELP);
        return Ok(());
    }
    const EXAMPLE: &str =
        "blacksmith-signer predict-vault --daily-keystore daily.json --recovery-keystore recovery.json";
    let flags = ParsedFlags::parse(
        "predict-vault",
        args,
        &[
            "--factory",
            "--verifier",
            "--profile-id",
            "--daily-pk",
            "--daily-keystore",
            "--recovery-pk",
            "--recovery-keystore",
            "--salt",
            "--expected-vault",
        ],
        &[],
    )?;

    let daily_pk = resolve_pk(flags.get("--daily-pk"), flags.get("--daily-keystore"))?
        .ok_or_else(|| {
            format!(
                "missing daily public key: pass --daily-keystore <file> or --daily-pk <0x...> (e.g. {EXAMPLE})"
            )
        })?;
    let recovery_pk = resolve_pk(flags.get("--recovery-pk"), flags.get("--recovery-keystore"))?
        .ok_or_else(|| {
            format!(
                "missing recovery public key: pass --recovery-keystore <file> or --recovery-pk <0x...> (e.g. {EXAMPLE})"
            )
        })?;

    let factory = match flags.get("--factory") {
        Some(h) => hex_to_fixed::<20>(h).map_err(|e| format!("invalid --factory: {e}"))?,
        None => first_release_factory_bytes(),
    };
    let verifier = match flags.get("--verifier") {
        Some(h) => hex_to_fixed::<20>(h).map_err(|e| format!("invalid --verifier: {e}"))?,
        None => first_release_verifier_bytes(),
    };
    let profile_id = match flags.get("--profile-id") {
        Some(h) => hex_to_fixed::<32>(h).map_err(|e| format!("invalid --profile-id: {e}"))?,
        None => derive_first_release_profile_id(),
    };
    let salt = match flags.get("--salt") {
        Some(h) => hex_to_fixed::<32>(h).map_err(|e| format!("invalid --salt: {e}"))?,
        None => [0u8; 32],
    };

    let (vault, init_code_hash) =
        predict_vault_address(&factory, &verifier, &profile_id, &daily_pk, &recovery_pk, &salt)
            .map_err(|e| e.to_string())?;

    let expected = match flags.get("--expected-vault") {
        Some(h) => Some(hex_to_fixed::<20>(h).map_err(|e| format!("invalid --expected-vault: {e}"))?),
        None => None,
    };
    let matched = expected.map(|exp| exp == vault);

    let out = json!({
        "protocol": PROTOCOL_VERSION,
        "vault": bytes_to_hex(&vault),
        "vaultChecksum": checksum_address(&vault),
        "factory": bytes_to_hex(&factory),
        "verifier": bytes_to_hex(&verifier),
        "profileId": bytes_to_hex(&profile_id),
        "salt": bytes_to_hex(&salt),
        "dailyPk": bytes_to_hex(&daily_pk),
        "dailyFingerprint": bytes_to_hex(&compute_key_fingerprint(&daily_pk)),
        "recoveryPk": bytes_to_hex(&recovery_pk),
        "recoveryFingerprint": bytes_to_hex(&compute_key_fingerprint(&recovery_pk)),
        "initCodeHash": bytes_to_hex(&init_code_hash),
        "matched": matched,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());

    if let Some(false) = matched {
        return Err(format!(
            "predicted CREATE2 vault {} does not match --expected-vault {}",
            bytes_to_hex(&vault),
            bytes_to_hex(&expected.unwrap())
        ));
    }
    Ok(())
}

pub fn cmd_verify_descriptor(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        print!("{}", help::VERIFY_DESCRIPTOR_HELP);
        return Ok(());
    }
    const EXAMPLE: &str = "blacksmith-signer verify-descriptor --descriptor-file vault.descriptor.json --daily-keystore daily.json --recovery-keystore recovery.json";
    let flags = ParsedFlags::parse(
        "verify-descriptor",
        args,
        &[
            "--descriptor-file",
            "--daily-pk",
            "--daily-keystore",
            "--recovery-pk",
            "--recovery-keystore",
        ],
        &[],
    )?;

    let desc_path = PathBuf::from(flags.require("verify-descriptor", "--descriptor-file", EXAMPLE)?);
    let daily_pk = resolve_pk(flags.get("--daily-pk"), flags.get("--daily-keystore"))?
        .ok_or_else(|| {
            format!(
                "missing daily public key: pass --daily-keystore <file> or --daily-pk <0x...> (e.g. {EXAMPLE})"
            )
        })?;
    let recovery_pk = resolve_pk(flags.get("--recovery-pk"), flags.get("--recovery-keystore"))?
        .ok_or_else(|| {
            format!(
                "missing recovery public key: pass --recovery-keystore <file> or --recovery-pk <0x...> (e.g. {EXAMPLE})"
            )
        })?;

    let text = fs::read_to_string(&desc_path)
        .map_err(|e| format!("read {}: {e}", desc_path.display()))?;
    let desc: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid descriptor JSON: {e}"))?;

    let version = desc["version"].as_str().unwrap_or_default();
    if version != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported descriptor version '{version}' (expected '{PROTOCOL_VERSION}')"
        ));
    }
    let claimed_vault = hex_to_fixed::<20>(
        desc["vault"]
            .as_str()
            .ok_or_else(|| "descriptor missing 'vault' address".to_string())?,
    )
    .map_err(|e| format!("descriptor vault: {e}"))?;
    let factory = hex_to_fixed::<20>(
        desc["factory"]
            .as_str()
            .ok_or_else(|| "descriptor missing 'factory' address".to_string())?,
    )
    .map_err(|e| format!("descriptor factory: {e}"))?;
    let verifier = hex_to_fixed::<20>(
        desc["verifier"]
            .as_str()
            .ok_or_else(|| "descriptor missing 'verifier' address".to_string())?,
    )
    .map_err(|e| format!("descriptor verifier: {e}"))?;
    let profile_id = hex_to_fixed::<32>(
        desc["profileId"]
            .as_str()
            .ok_or_else(|| "descriptor missing 'profileId'".to_string())?,
    )
    .map_err(|e| format!("descriptor profileId: {e}"))?;
    let salt = hex_to_fixed::<32>(
        desc["salt"]
            .as_str()
            .ok_or_else(|| "descriptor missing 'salt'".to_string())?,
    )
    .map_err(|e| format!("descriptor salt: {e}"))?;

    let (predicted, _) =
        predict_vault_address(&factory, &verifier, &profile_id, &daily_pk, &recovery_pk, &salt)
            .map_err(|e| e.to_string())?;
    let valid = predicted == claimed_vault;
    let reason = if valid {
        None
    } else {
        Some(format!(
            "descriptor vault {} does not match CREATE2 prediction {} (possible key substitution or salt mismatch)",
            bytes_to_hex(&claimed_vault),
            bytes_to_hex(&predicted)
        ))
    };

    let out = json!({
        "valid": valid,
        "protocol": PROTOCOL_VERSION,
        "vault": bytes_to_hex(&claimed_vault),
        "predictedVault": bytes_to_hex(&predicted),
        "predictedVaultChecksum": checksum_address(&predicted),
        "factory": bytes_to_hex(&factory),
        "verifier": bytes_to_hex(&verifier),
        "profileId": bytes_to_hex(&profile_id),
        "salt": bytes_to_hex(&salt),
        "dailyFingerprint": bytes_to_hex(&compute_key_fingerprint(&daily_pk)),
        "recoveryFingerprint": bytes_to_hex(&compute_key_fingerprint(&recovery_pk)),
        "reason": reason,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());

    if valid {
        Ok(())
    } else {
        Err(reason.unwrap())
    }
}
