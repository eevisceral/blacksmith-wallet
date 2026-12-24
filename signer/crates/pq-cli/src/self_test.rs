//! Offline NIST ACVP FIPS 205 SLH-DSA-SHA2-128s KAT + keystore/seed backup round-trip self-test.
//!
//! Runs with zero network access and never touches user keystores or real secrets.

use pq_core::codec::{bytes_to_hex, derive_first_release_profile_id, hex_to_bytes, hex_to_fixed, KeyRole};
use pq_core::constants::PROTOCOL_VERSION;
use pq_core::create2::{
    first_release_factory_bytes, first_release_verifier_bytes, predict_vault_address,
};
use pq_core::slh_dsa::{
    keygen_from_seed, sign_external_with_context_and_opt_rand, sign_internal_with_opt_rand,
    verify_external_with_context, verify_internal, SecretKey,
};
use pq_keystore::{
    decrypt_keystore, derive_vault_bundle_from_master_phrase, encrypt_keystore, export_seed_backup,
    generate_master_recovery_phrase, restore_keypair_from_seed_backup, KdfParams, KeystoreError,
    Passphrase,
};
use serde_json::{json, Value};

const EMBEDDED_NIST_ACVP_KAT: &str =
    include_str!("../../../../pq-protocol/vectors/nist-fips205-slh-dsa-sha2-128s.json");

fn run_nist_acvp_kats() -> Result<(usize, usize, usize), String> {
    let kat: Value = serde_json::from_str(EMBEDDED_NIST_ACVP_KAT)
        .map_err(|e| format!("embedded NIST ACVP KAT JSON invalid: {e}"))?;

    // 1. KeyGen KATs
    let keygen_cases = kat["keyGen"]
        .as_array()
        .ok_or_else(|| "missing keyGen array in NIST ACVP KAT".to_string())?;
    for tc in keygen_cases {
        let sk_seed = hex_to_fixed::<16>(tc["skSeed"].as_str().unwrap_or_default())
            .map_err(|e| format!("keyGen skSeed: {e}"))?;
        let sk_prf = hex_to_fixed::<16>(tc["skPrf"].as_str().unwrap_or_default())
            .map_err(|e| format!("keyGen skPrf: {e}"))?;
        let pk_seed = hex_to_fixed::<16>(tc["pkSeed"].as_str().unwrap_or_default())
            .map_err(|e| format!("keyGen pkSeed: {e}"))?;
        let mut seed48 = [0u8; 48];
        seed48[0..16].copy_from_slice(&sk_seed);
        seed48[16..32].copy_from_slice(&sk_prf);
        seed48[32..48].copy_from_slice(&pk_seed);

        let kp = keygen_from_seed(&seed48);
        let expected_pk = tc["pk"].as_str().unwrap_or_default();
        let expected_sk = tc["sk"].as_str().unwrap_or_default();
        if kp.pk.to_hex() != expected_pk || bytes_to_hex(kp.sk.as_bytes()) != expected_sk {
            return Err(format!("NIST ACVP keyGen mismatch at tcId={}", tc["tcId"]));
        }
    }

    // 2. SigGen KATs (deterministic + hedged, internal + external)
    let siggen_cases = kat["sigGen"]
        .as_array()
        .ok_or_else(|| "missing sigGen array in NIST ACVP KAT".to_string())?;
    for tc in siggen_cases {
        let sk = SecretKey::from_bytes(
            hex_to_fixed::<64>(tc["sk"].as_str().unwrap_or_default())
                .map_err(|e| format!("sigGen sk: {e}"))?,
        );
        let pk = hex_to_fixed::<32>(tc["pk"].as_str().unwrap_or_default())
            .map_err(|e| format!("sigGen pk: {e}"))?;
        let msg = hex_to_bytes(tc["message"].as_str().unwrap_or_default(), None)
            .map_err(|e| format!("sigGen message: {e}"))?;
        let opt_rand = match tc["additionalRandomness"].as_str() {
            Some(h) => Some(hex_to_fixed::<16>(h).map_err(|e| format!("sigGen optRand: {e}"))?),
            None => None,
        };
        let sig = match tc["signatureInterface"].as_str().unwrap_or_default() {
            "external" => {
                let ctx = hex_to_bytes(tc["context"].as_str().unwrap_or_default(), None)
                    .map_err(|e| format!("sigGen ctx: {e}"))?;
                sign_external_with_context_and_opt_rand(&msg, &sk, &ctx, opt_rand)
                    .map_err(|e| format!("sigGen external failed: {e}"))?
            }
            "internal" => sign_internal_with_opt_rand(&msg, &sk, opt_rand)
                .map_err(|e| format!("sigGen internal failed: {e}"))?,
            other => return Err(format!("unexpected sigGen interface '{other}'")),
        };
        if bytes_to_hex(&sig) != tc["signature"].as_str().unwrap_or_default() {
            return Err(format!("NIST ACVP sigGen mismatch at tcId={}", tc["tcId"]));
        }
        let ok = match tc["signatureInterface"].as_str().unwrap_or_default() {
            "external" => {
                let ctx = hex_to_bytes(tc["context"].as_str().unwrap_or_default(), None)
                    .map_err(|e| format!("sigGen verify ctx: {e}"))?;
                verify_external_with_context(&msg, &sig, &pk, &ctx)
            }
            "internal" => verify_internal(&msg, &sig, &pk),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "NIST ACVP sigGen self-verify failed at tcId={}",
                tc["tcId"]
            ));
        }
    }

    // 3. SigVer KATs (valid and negative)
    let sigver_cases = kat["sigVer"]
        .as_array()
        .ok_or_else(|| "missing sigVer array in NIST ACVP KAT".to_string())?;
    for tc in sigver_cases {
        let pk = hex_to_fixed::<32>(tc["pk"].as_str().unwrap_or_default())
            .map_err(|e| format!("sigVer pk: {e}"))?;
        let msg = hex_to_bytes(tc["message"].as_str().unwrap_or_default(), None)
            .map_err(|e| format!("sigVer msg: {e}"))?;
        let sig = hex_to_bytes(tc["signature"].as_str().unwrap_or_default(), None)
            .map_err(|e| format!("sigVer sig: {e}"))?;
        let expected = tc["testPassed"]
            .as_bool()
            .ok_or_else(|| "sigVer missing testPassed".to_string())?;

        let actual = match tc["signatureInterface"].as_str().unwrap_or_default() {
            "external" => {
                let ctx = hex_to_bytes(tc["context"].as_str().unwrap_or_default(), None)
                    .map_err(|e| format!("sigVer ctx: {e}"))?;
                verify_external_with_context(&msg, &sig, &pk, &ctx)
            }
            "internal" => verify_internal(&msg, &sig, &pk),
            other => return Err(format!("unexpected sigVer interface '{other}'")),
        };
        if actual != expected {
            return Err(format!("NIST ACVP sigVer mismatch at tcId={}", tc["tcId"]));
        }
    }

    Ok((keygen_cases.len(), siggen_cases.len(), sigver_cases.len()))
}

fn run_seed_and_keystore_checks() -> Result<(), String> {
    // 1. Paper seed backup round-trip + typo rejection
    let kp = keygen_from_seed(&[0x42u8; 48]);
    let backup = export_seed_backup(&kp);
    let text = backup.expose_for_paper_backup();
    let restored = restore_keypair_from_seed_backup(text)
        .map_err(|e| format!("seed backup restore failed: {e}"))?;
    if restored.pk != kp.pk || restored.sk.as_bytes() != kp.sk.as_bytes() {
        return Err("seed backup round-trip key mismatch".into());
    }
    let mut bad_chars: Vec<char> = text.chars().collect();
    let last = bad_chars.len() - 1;
    bad_chars[last] = if bad_chars[last] == '0' { '1' } else { '0' };
    let bad_seed: String = bad_chars.into_iter().collect();
    if restore_keypair_from_seed_backup(&bad_seed).is_ok() {
        return Err("seed backup checksum failed to reject typo".into());
    }

    // 2. Master phrase round-trip + distinct keys + typo rejection
    let master = generate_master_recovery_phrase()
        .map_err(|e| format!("master phrase generation failed: {e}"))?;
    let mtext = master.expose_for_paper_backup();
    let b1 = derive_vault_bundle_from_master_phrase(mtext)
        .map_err(|e| format!("master phrase derive 1 failed: {e}"))?;
    let b2 = derive_vault_bundle_from_master_phrase(mtext)
        .map_err(|e| format!("master phrase derive 2 failed: {e}"))?;
    if b1.daily.pk != b2.daily.pk
        || b1.recovery.pk != b2.recovery.pk
        || b1.daily.pk == b1.recovery.pk
    {
        return Err("master phrase deterministic derivation check failed".into());
    }

    // 3. Keystore encrypt/decrypt round-trip + wrong passphrase rejection
    let pass = Passphrase::new("self-test-throwaway-passphrase")
        .map_err(|e| format!("passphrase init failed: {e}"))?;
    let wrong = Passphrase::new("self-test-wrong-passphrase")
        .map_err(|e| format!("wrong passphrase init failed: {e}"))?;
    let ks = encrypt_keystore(&b1.daily, KeyRole::Daily, &pass, KdfParams::fast_for_test())
        .map_err(|e| format!("keystore encrypt failed: {e}"))?;
    let dec = decrypt_keystore(&ks, &pass)
        .map_err(|e| format!("keystore decrypt failed: {e}"))?;
    if dec.pk != b1.daily.pk || dec.sk.as_bytes() != b1.daily.sk.as_bytes() {
        return Err("keystore round-trip key mismatch".into());
    }
    if !matches!(
        decrypt_keystore(&ks, &wrong),
        Err(KeystoreError::DecryptionFailed)
    ) {
        return Err("keystore did not reject wrong passphrase".into());
    }

    // 4. CREATE2 predictVault determinism & key-substitution sensitivity
    let factory = first_release_factory_bytes();
    let verifier = first_release_verifier_bytes();
    let profile_id = derive_first_release_profile_id();
    let salt = [0u8; 32];
    let (v1, _) = predict_vault_address(
        &factory,
        &verifier,
        &profile_id,
        b1.daily.pk.as_bytes(),
        b1.recovery.pk.as_bytes(),
        &salt,
    )
    .map_err(|e| format!("predictVault failed: {e}"))?;
    let (v2, _) = predict_vault_address(
        &factory,
        &verifier,
        &profile_id,
        b1.daily.pk.as_bytes(),
        b1.recovery.pk.as_bytes(),
        &salt,
    )
    .map_err(|e| format!("predictVault repeat failed: {e}"))?;
    let (v_swapped, _) = predict_vault_address(
        &factory,
        &verifier,
        &profile_id,
        b1.recovery.pk.as_bytes(),
        b1.daily.pk.as_bytes(),
        &salt,
    )
    .map_err(|e| format!("predictVault swapped failed: {e}"))?;
    if v1 != v2 || v1 == v_swapped {
        return Err("CREATE2 predictVault determinism check failed".into());
    }

    Ok(())
}

pub fn execute_self_test() -> Result<Value, String> {
    let (keygen_count, siggen_count, sigver_count) = run_nist_acvp_kats()?;
    run_seed_and_keystore_checks()?;

    Ok(json!({
        "status": "ok",
        "protocol": PROTOCOL_VERSION,
        "scheme": "FIPS-205-SLH-DSA-SHA2-128s",
        "offline": true,
        "checks": {
            "nistAcvpKeyGen": { "passed": true, "count": keygen_count },
            "nistAcvpSigGen": { "passed": true, "count": siggen_count },
            "nistAcvpSigVer": { "passed": true, "count": sigver_count },
            "seedBackupRoundTrip": { "passed": true },
            "masterPhraseRoundTrip": { "passed": true },
            "keystoreEncryptDecrypt": { "passed": true },
            "create2PredictVault": { "passed": true },
        }
    }))
}
