use std::path::PathBuf;

use pq_core::codec::{bytes_to_hex, hex_to_bytes, hex_to_fixed};
use pq_core::slh_dsa::{
    keygen_from_seed, sign_external_with_context_and_opt_rand, sign_internal_with_opt_rand,
    verify_external, verify_external_with_context, verify_internal, SecretKey,
};
use serde_json::Value;

fn load_nist_kat() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../pq-protocol/vectors/nist-fips205-slh-dsa-sha2-128s.json")
        .canonicalize()
        .expect("nist kat file");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("valid kat json")
}

#[test]
fn nist_acvp_fips205_keygen_kats() {
    let kat = load_nist_kat();
    assert_eq!(
        kat["provenance"]["parameterSet"].as_str().unwrap(),
        "SLH-DSA-SHA2-128s"
    );
    let cases = kat["keyGen"].as_array().unwrap();
    assert!(cases.len() >= 3);
    for tc in cases {
        let sk_seed = hex_to_fixed::<16>(tc["skSeed"].as_str().unwrap()).unwrap();
        let sk_prf = hex_to_fixed::<16>(tc["skPrf"].as_str().unwrap()).unwrap();
        let pk_seed = hex_to_fixed::<16>(tc["pkSeed"].as_str().unwrap()).unwrap();
        let mut seed48 = [0u8; 48];
        seed48[0..16].copy_from_slice(&sk_seed);
        seed48[16..32].copy_from_slice(&sk_prf);
        seed48[32..48].copy_from_slice(&pk_seed);

        let kp = keygen_from_seed(&seed48);
        assert_eq!(
            kp.pk.to_hex(),
            tc["pk"].as_str().unwrap(),
            "keyGen pk mismatch tcId={}",
            tc["tcId"]
        );
        assert_eq!(
            bytes_to_hex(kp.sk.as_bytes()),
            tc["sk"].as_str().unwrap(),
            "keyGen sk mismatch tcId={}",
            tc["tcId"]
        );
    }
}

#[test]
fn nist_acvp_fips205_siggen_kats_deterministic_and_hedged() {
    let kat = load_nist_kat();
    let cases = kat["sigGen"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for tc in cases {
        let sk = SecretKey::from_bytes(hex_to_fixed::<64>(tc["sk"].as_str().unwrap()).unwrap());
        let pk = hex_to_fixed::<32>(tc["pk"].as_str().unwrap()).unwrap();
        let msg = hex_to_bytes(tc["message"].as_str().unwrap(), None).unwrap();
        let opt_rand = tc["additionalRandomness"]
            .as_str()
            .map(|h| hex_to_fixed::<16>(h).unwrap());

        let sig = match tc["signatureInterface"].as_str().unwrap() {
            "external" => {
                let ctx = hex_to_bytes(tc["context"].as_str().unwrap(), None).unwrap();
                sign_external_with_context_and_opt_rand(&msg, &sk, &ctx, opt_rand).unwrap()
            }
            "internal" => sign_internal_with_opt_rand(&msg, &sk, opt_rand).unwrap(),
            other => panic!("unexpected interface {other}"),
        };

        assert_eq!(
            bytes_to_hex(&sig),
            tc["signature"].as_str().unwrap(),
            "sigGen mismatch tgId={} tcId={}",
            tc["tgId"],
            tc["tcId"]
        );

        let verified = match tc["signatureInterface"].as_str().unwrap() {
            "external" => {
                let ctx = hex_to_bytes(tc["context"].as_str().unwrap(), None).unwrap();
                verify_external_with_context(&msg, &sig, &pk, &ctx)
            }
            "internal" => verify_internal(&msg, &sig, &pk),
            _ => unreachable!(),
        };
        assert!(verified, "sigGen self-verify failed tcId={}", tc["tcId"]);
    }
}

#[test]
fn nist_acvp_fips205_sigver_kats_valid_and_invalid() {
    let kat = load_nist_kat();
    let cases = kat["sigVer"].as_array().unwrap();
    assert!(cases.len() >= 7);
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for tc in cases {
        let pk = hex_to_fixed::<32>(tc["pk"].as_str().unwrap()).unwrap();
        let msg = hex_to_bytes(tc["message"].as_str().unwrap(), None).unwrap();
        let sig = hex_to_bytes(tc["signature"].as_str().unwrap(), None).unwrap();
        let expected = tc["testPassed"].as_bool().unwrap();

        let actual = match tc["signatureInterface"].as_str().unwrap() {
            "external" => {
                let ctx = hex_to_bytes(tc["context"].as_str().unwrap(), None).unwrap();
                verify_external_with_context(&msg, &sig, &pk, &ctx)
            }
            "internal" => verify_internal(&msg, &sig, &pk),
            other => panic!("unexpected interface {other}"),
        };

        assert_eq!(
            actual, expected,
            "sigVer mismatch tgId={} tcId={}",
            tc["tgId"], tc["tcId"]
        );
        if expected {
            valid_count += 1;
        } else {
            invalid_count += 1;
        }
    }
    assert!(valid_count >= 2);
    assert!(invalid_count >= 4);
}

#[test]
fn nist_acvp_solidity_empty_context_vectors() {
    let kat = load_nist_kat();
    for tc in kat["solidityEmptyContext"].as_array().unwrap() {
        let pk = hex_to_fixed::<32>(tc["pk"].as_str().unwrap()).unwrap();
        let msg = hex_to_bytes(tc["message"].as_str().unwrap(), None).unwrap();
        let sig = hex_to_bytes(tc["signature"].as_str().unwrap(), None).unwrap();
        assert!(verify_external(&msg, &sig, &pk));

        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert!(!verify_external(&msg, &bad_sig, &pk));
    }
}
