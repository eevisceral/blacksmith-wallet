use std::path::PathBuf;

use pq_core::codec::{
    bytes_to_hex, compute_key_fingerprint, compute_operation_id, compute_pending_id,
    decode_operation, decode_possession_message, decode_setup_challenge,
    derive_first_release_profile_id, encode_operation, encode_possession_message,
    encode_setup_challenge, hex_to_bytes, hex_to_fixed, parse_u256_be, ChangeMask, KeyRole,
    Operation, OperationBody, PayLeg, SetupChallenge,
};
use pq_core::constants::{PROTOCOL_VERSION, SIG_LEN};
use pq_core::envelope::{summarize_operation, SignedEnvelope, UnsignedIntent};
use pq_core::slh_dsa::{
    keygen_from_seed, sign_external, sign_external_deterministic, verify_before_export,
    verify_external, verify_external_with_context,
};
use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn load_json(rel: &str) -> Value {
    let path = repo_root().join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("valid json")
}

fn make_seed(tag: u8) -> [u8; 48] {
    let mut s = [0u8; 48];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = (((i + 1) * 17 + (tag as usize) * 31) & 0xff) as u8;
    }
    s
}

#[test]
fn canonical_v1_profile_keys_and_positive_operations_match_byte_for_byte() {
    let vecs = load_json("pq-protocol/vectors/canonical-v1.json");

    // 1. profileId
    let derived_profile = bytes_to_hex(&derive_first_release_profile_id());
    assert_eq!(derived_profile, vecs["profileId"].as_str().unwrap());

    // 2. key fingerprints
    for (_, entry) in vecs["keys"].as_object().unwrap() {
        let pk = hex_to_fixed::<32>(entry["pk"].as_str().unwrap()).unwrap();
        let fp = bytes_to_hex(&compute_key_fingerprint(&pk));
        assert_eq!(fp, entry["fingerprint"].as_str().unwrap());
    }

    // 3. positive operations round-trip & operationId
    for (name, entry) in vecs["operations"].as_object().unwrap() {
        let expected_hex = entry["hex"].as_str().unwrap();
        let expected_len = entry["byteLength"].as_u64().unwrap() as usize;
        let expected_op_id = entry["operationId"].as_str().unwrap();

        let raw = hex_to_bytes(expected_hex, Some(expected_len)).unwrap();
        let decoded = decode_operation(&raw).unwrap_or_else(|e| panic!("{name} decode: {e}"));
        let reencoded = encode_operation(&decoded).unwrap_or_else(|e| panic!("{name} encode: {e}"));
        assert_eq!(bytes_to_hex(&reencoded), expected_hex, "{name} round-trip hex");

        let op_id = compute_operation_id(&raw).unwrap();
        assert_eq!(bytes_to_hex(&op_id), expected_op_id, "{name} operationId");

        // Ensure HumanSummary parses cleanly from raw canonical bytes
        let summary = summarize_operation(&raw).unwrap();
        assert_eq!(summary.operation_id, expected_op_id);
        assert_eq!(summary.protocol, PROTOCOL_VERSION);
    }

    // 4. pendingId derivation
    let start_hex = vecs["operations"]["startRecovery"]["hex"].as_str().unwrap();
    let start_raw = hex_to_bytes(start_hex, None).unwrap();
    let vault = hex_to_fixed::<20>(
        vecs["operations"]["startRecovery"]["fields"]["vault"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let pending_id = compute_pending_id(&vault, 1, 0, &start_raw).unwrap();
    assert_eq!(
        bytes_to_hex(&pending_id),
        vecs["derived"]["startRecoveryPendingId"].as_str().unwrap()
    );

    // 5. BKVPK001 possession proofs
    for (name, entry) in vecs["possession"].as_object().unwrap() {
        let expected_hex = entry["hex"].as_str().unwrap();
        let expected_len = entry["byteLength"].as_u64().unwrap() as usize;
        let expected_role = entry["role"].as_u64().unwrap() as u8;

        let raw = hex_to_bytes(expected_hex, Some(expected_len)).unwrap();
        let decoded = decode_possession_message(&raw).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded.role as u8, expected_role);
        let reencoded = encode_possession_message(decoded.role, &decoded.op_bytes).unwrap();
        assert_eq!(bytes_to_hex(&reencoded), expected_hex);
    }

    // 6. BKVSE001 setup challenge
    let setup_entry = &vecs["setup"]["daily"];
    let setup_hex = setup_entry["hex"].as_str().unwrap();
    let setup_len = setup_entry["byteLength"].as_u64().unwrap() as usize;
    let setup_raw = hex_to_bytes(setup_hex, Some(setup_len)).unwrap();
    let setup_decoded = decode_setup_challenge(&setup_raw).unwrap();
    assert_eq!(setup_decoded.role, KeyRole::Daily);
    let setup_reencoded = encode_setup_challenge(&setup_decoded).unwrap();
    assert_eq!(bytes_to_hex(&setup_reencoded), setup_hex);
}

#[test]
fn canonical_v1_negative_operations_reject_with_exact_error_codes() {
    let vecs = load_json("pq-protocol/vectors/canonical-v1.json");
    for entry in vecs["negativeOperations"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let raw = hex_to_bytes(entry["hex"].as_str().unwrap(), None).unwrap();
        let expected = entry["expectedError"].as_str().unwrap();
        let err = decode_operation(&raw)
            .expect_err(&format!("negative vector {name} unexpectedly succeeded"));
        assert_eq!(err.code, expected, "wrong error code for {name}");
    }
}

#[test]
fn verifier_vectors_v1_verify_and_reject_tampering() {
    let vecs = load_json("pq-protocol/vectors/verifier-vectors-v1.json");
    for case in vecs["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let pk = hex_to_bytes(case["pk"].as_str().unwrap(), Some(32)).unwrap();
        let msg = hex_to_bytes(case["message"].as_str().unwrap(), None).unwrap();
        let sig = hex_to_bytes(case["signature"].as_str().unwrap(), Some(SIG_LEN)).unwrap();

        assert!(verify_external(&msg, &sig, &pk), "{name} should verify");

        // Non-empty context must fail pure empty-context signature
        assert!(
            !verify_external_with_context(&msg, &sig, &pk, b"ctx"),
            "{name} must reject non-empty context"
        );

        // Single-bit signature flip must fail
        let mut bad_sig = sig.clone();
        bad_sig[42] ^= 0x01;
        assert!(!verify_external(&msg, &bad_sig, &pk), "{name} must reject flipped sig");

        // Single-bit message flip must fail
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 0x01;
        assert!(!verify_external(&bad_msg, &sig, &pk), "{name} must reject flipped msg");
    }
}

#[test]
fn vault_signed_v1_keygen_sign_and_verify_match_byte_for_byte() {
    let vecs = load_json("pq-protocol/vectors/vault-signed-v1.json");

    let daily1 = keygen_from_seed(&make_seed(1));
    let recovery1 = keygen_from_seed(&make_seed(2));
    let daily2 = keygen_from_seed(&make_seed(3));
    let recovery2 = keygen_from_seed(&make_seed(4));

    assert_eq!(daily1.pk.to_hex(), vecs["keys"]["daily1"].as_str().unwrap());
    assert_eq!(
        recovery1.pk.to_hex(),
        vecs["keys"]["recovery1"].as_str().unwrap()
    );
    assert_eq!(daily2.pk.to_hex(), vecs["keys"]["daily2"].as_str().unwrap());
    assert_eq!(
        recovery2.pk.to_hex(),
        vecs["keys"]["recovery2"].as_str().unwrap()
    );

    // Zero-secret leakage in Debug formatting
    assert!(!format!("{daily1:?}").contains(&hex::encode(&daily1.sk.as_bytes()[..8])));
    assert!(format!("{:?}", daily1.sk).contains("REDACTED"));

    // Deterministic Rust signing matches JS reference golden signature byte-for-byte
    let pay_op = hex_to_bytes(vecs["paySingle"]["op"].as_str().unwrap(), None).unwrap();
    let expected_pay_sig = vecs["paySingle"]["sig"].as_str().unwrap();
    let rust_pay_sig = sign_external_deterministic(&pay_op, &daily1.sk).unwrap();
    assert_eq!(rust_pay_sig.len(), SIG_LEN);
    assert_eq!(bytes_to_hex(&rust_pay_sig), expected_pay_sig);
    verify_before_export(&pay_op, &rust_pay_sig, &daily1.pk).unwrap();

    // Default sign_external uses hedged mode (OS CSPRNG opt_rand): distinct valid signatures
    let hedged_a = sign_external(&pay_op, &daily1.sk).unwrap();
    let hedged_b = sign_external(&pay_op, &daily1.sk).unwrap();
    assert_ne!(hedged_a, hedged_b, "hedged signing must use fresh opt_rand");
    verify_before_export(&pay_op, &hedged_a, &daily1.pk).unwrap();
    verify_before_export(&pay_op, &hedged_b, &daily1.pk).unwrap();

    // Fault-injection check on verify_before_export
    let mut corrupted = rust_pay_sig.clone();
    corrupted[0] ^= 0x80;
    assert!(verify_before_export(&pay_op, &corrupted, &daily1.pk).is_err());

    // Verify all multi-sig operations in vault-signed-v1.json
    let rotate_op = hex_to_bytes(vecs["rotateBoth"]["op"].as_str().unwrap(), None).unwrap();
    let rot_daily_sig = hex_to_bytes(vecs["rotateBoth"]["dailySig"].as_str().unwrap(), Some(SIG_LEN)).unwrap();
    let rot_rec_sig = hex_to_bytes(vecs["rotateBoth"]["recoverySig"].as_str().unwrap(), Some(SIG_LEN)).unwrap();
    let rot_poss_daily = hex_to_bytes(vecs["rotateBoth"]["possDaily"].as_str().unwrap(), Some(SIG_LEN)).unwrap();
    let rot_poss_rec = hex_to_bytes(vecs["rotateBoth"]["possRecovery"].as_str().unwrap(), Some(SIG_LEN)).unwrap();
    assert!(verify_external(&rotate_op, &rot_daily_sig, daily1.pk.as_bytes()));
    assert!(verify_external(&rotate_op, &rot_rec_sig, recovery1.pk.as_bytes()));
    assert!(verify_external(
        &encode_possession_message(KeyRole::Daily, &rotate_op).unwrap(),
        &rot_poss_daily,
        daily2.pk.as_bytes()
    ));
    assert!(verify_external(
        &encode_possession_message(KeyRole::Recovery, &rotate_op).unwrap(),
        &rot_poss_rec,
        recovery2.pk.as_bytes()
    ));

    // Envelope schema validation
    let intent = UnsignedIntent {
        version: PROTOCOL_VERSION.to_string(),
        operation_id: Some(vecs["paySingle"]["opId"].as_str().unwrap().to_string()),
        op_hex: vecs["paySingle"]["op"].as_str().unwrap().to_string(),
        created_at: 1_800_000_000,
    };
    intent.validate().unwrap();

    let env = SignedEnvelope {
        version: PROTOCOL_VERSION.to_string(),
        operation_id: vecs["paySingle"]["opId"].as_str().unwrap().to_string(),
        op_hex: vecs["paySingle"]["op"].as_str().unwrap().to_string(),
        signatures: vec![expected_pay_sig.to_string()],
    };
    env.validate().unwrap();
}

#[test]
fn construct_and_encode_all_operation_variants() {
    let profile_id = derive_first_release_profile_id();
    let vault = [0x11u8; 20];
    let pay = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_000_900,
        body: OperationBody::Pay {
            legs: vec![PayLeg {
                recipient: [0x22u8; 20],
                amount: parse_u256_be("1500000000000000000").unwrap(),
            }],
        },
    };
    let raw = encode_operation(&pay).unwrap();
    let summary = summarize_operation(&raw).unwrap();
    assert_eq!(summary.total_eth.as_deref(), Some("1.5"));
    assert_eq!(summary.legs[0].amount_eth, "1.5");

    let rotate = Operation {
        chain_id: 1,
        vault,
        profile_id,
        key_epoch: 0,
        sequence: 0,
        valid_from: 1_800_000_000,
        valid_until: 1_800_086_400,
        body: OperationBody::Rotate {
            change_mask: ChangeMask::Daily,
            new_daily_pk: [0x33u8; 32],
            new_recovery_pk: [0x44u8; 32],
        },
    };
    assert_eq!(rotate.expected_signature_count(), 3);
    assert_eq!(encode_operation(&rotate).unwrap().len(), 162);

    let setup = SetupChallenge {
        chain_id: 1,
        factory: [0x22u8; 20],
        profile_id,
        vault,
        daily_pk: [0x11u8; 32],
        recovery_pk: [0x22u8; 32],
        challenge: [0x55u8; 32],
        role: KeyRole::Recovery,
    };
    let setup_bytes = encode_setup_challenge(&setup).unwrap();
    assert_eq!(decode_setup_challenge(&setup_bytes).unwrap(), setup);
}
