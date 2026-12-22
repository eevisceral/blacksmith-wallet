//! Offline deterministic CREATE2 address prediction for `PQVaultFactory` (`contracts-pq/src/PQVaultFactory.sol`).
//!
//! Matches `PQVaultFactory.predictVault(initialDailyPk, initialRecoveryPk, salt)` byte-for-byte so
//! the trusted signer can independently verify `AccountDescriptor.vault` and detect browser/host
//! substitution of `recoveryPk` or `dailyPk` before funding or deployment.

use crate::codec::{hex_to_fixed, keccak256, ProtocolError};
use crate::constants::{ADDRESS_LEN, BYTES32_LEN, PK_LEN};

/// Compiled `type(PQVault).creationCode` (solc 0.8.30, prague, via_ir=true, runs=200, bytecode_hash=none).
pub const PQ_VAULT_CREATION_CODE: &[u8] = include_bytes!("pq_vault_creation_code.bin");

/// Deterministic first-release Ethereum L1 `SLHDSASHA2128sOpt` verifier address (DeployPQ.s.sol, salt = 0).
pub const FIRST_RELEASE_VERIFIER_ADDRESS: &str = "0x9f88421d5c60bd27ecc3f57d26bc5e3543e5816c";

/// Deterministic first-release Ethereum L1 `PQVaultFactory` address (DeployPQ.s.sol, salt = 0).
pub const FIRST_RELEASE_FACTORY_ADDRESS: &str = "0x725b30b24daf3ad845470f522199ccb4a25481dc";

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Compute `keccak256(abi.encodePacked(type(PQVault).creationCode, abi.encode(verifier, profileId, dailyPk, recoveryPk)))`.
pub fn pq_vault_init_code_hash(
    verifier: &[u8; ADDRESS_LEN],
    profile_id: &[u8; BYTES32_LEN],
    daily_pk: &[u8; PK_LEN],
    recovery_pk: &[u8; PK_LEN],
) -> Result<[u8; 32], ProtocolError> {
    if is_zero(verifier) {
        return Err(ProtocolError::new(
            "INVALID_CONFIG",
            "verifier address must be non-zero",
        ));
    }
    if is_zero(profile_id) {
        return Err(ProtocolError::new(
            "INVALID_CONFIG",
            "profileId must be non-zero",
        ));
    }
    if is_zero(daily_pk) || is_zero(recovery_pk) || daily_pk == recovery_pk {
        return Err(ProtocolError::new(
            "INVALID_CONFIG",
            "dailyPk and recoveryPk must be non-zero and distinct",
        ));
    }

    let mut init_code = Vec::with_capacity(PQ_VAULT_CREATION_CODE.len() + 128);
    init_code.extend_from_slice(PQ_VAULT_CREATION_CODE);
    // abi.encode(address verifier, bytes32 profileId, bytes32 initialDailyPk, bytes32 initialRecoveryPk)
    init_code.extend_from_slice(&[0u8; 12]);
    init_code.extend_from_slice(verifier);
    init_code.extend_from_slice(profile_id);
    init_code.extend_from_slice(daily_pk);
    init_code.extend_from_slice(recovery_pk);

    Ok(keccak256(&init_code))
}

/// Deterministically predict the CREATE2 `PQVault` address deployed by `PQVaultFactory`.
pub fn predict_vault_address(
    factory: &[u8; ADDRESS_LEN],
    verifier: &[u8; ADDRESS_LEN],
    profile_id: &[u8; BYTES32_LEN],
    daily_pk: &[u8; PK_LEN],
    recovery_pk: &[u8; PK_LEN],
    salt: &[u8; BYTES32_LEN],
) -> Result<([u8; ADDRESS_LEN], [u8; 32]), ProtocolError> {
    if is_zero(factory) {
        return Err(ProtocolError::new(
            "INVALID_CONFIG",
            "factory address must be non-zero",
        ));
    }
    let init_code_hash = pq_vault_init_code_hash(verifier, profile_id, daily_pk, recovery_pk)?;

    let mut preimage = [0u8; 1 + ADDRESS_LEN + BYTES32_LEN + 32];
    preimage[0] = 0xff;
    preimage[1..21].copy_from_slice(factory);
    preimage[21..53].copy_from_slice(salt);
    preimage[53..85].copy_from_slice(&init_code_hash);

    let hash = keccak256(&preimage);
    let mut addr = [0u8; ADDRESS_LEN];
    addr.copy_from_slice(&hash[12..32]);
    Ok((addr, init_code_hash))
}

pub fn first_release_factory_bytes() -> [u8; ADDRESS_LEN] {
    hex_to_fixed::<ADDRESS_LEN>(FIRST_RELEASE_FACTORY_ADDRESS).expect("valid factory constant")
}

pub fn first_release_verifier_bytes() -> [u8; ADDRESS_LEN] {
    hex_to_fixed::<ADDRESS_LEN>(FIRST_RELEASE_VERIFIER_ADDRESS).expect("valid verifier constant")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{bytes_to_hex, derive_first_release_profile_id};

    #[test]
    fn predict_vault_rejects_invalid_keys_and_zero_addresses() {
        let factory = first_release_factory_bytes();
        let verifier = first_release_verifier_bytes();
        let profile_id = derive_first_release_profile_id();
        let daily = [0x11u8; 32];
        let recovery = [0x22u8; 32];
        let salt = [0u8; 32];

        assert!(predict_vault_address(&[0u8; 20], &verifier, &profile_id, &daily, &recovery, &salt).is_err());
        assert!(predict_vault_address(&factory, &[0u8; 20], &profile_id, &daily, &recovery, &salt).is_err());
        assert!(predict_vault_address(&factory, &verifier, &[0u8; 32], &daily, &recovery, &salt).is_err());
        assert!(predict_vault_address(&factory, &verifier, &profile_id, &[0u8; 32], &recovery, &salt).is_err());
        assert!(predict_vault_address(&factory, &verifier, &profile_id, &daily, &[0u8; 32], &salt).is_err());
        assert!(predict_vault_address(&factory, &verifier, &profile_id, &daily, &daily, &salt).is_err());
    }

    #[test]
    fn predict_vault_changes_on_any_input_change() {
        let factory = first_release_factory_bytes();
        let verifier = first_release_verifier_bytes();
        let profile_id = derive_first_release_profile_id();
        let daily = [0x11u8; 32];
        let recovery = [0x22u8; 32];
        let mut recovery2 = recovery;
        recovery2[31] ^= 0x01;
        let salt0 = [0u8; 32];
        let mut salt1 = [0u8; 32];
        salt1[31] = 1;

        let (a0, _) = predict_vault_address(&factory, &verifier, &profile_id, &daily, &recovery, &salt0).unwrap();
        let (a_rec, _) = predict_vault_address(&factory, &verifier, &profile_id, &daily, &recovery2, &salt0).unwrap();
        let (a_salt, _) = predict_vault_address(&factory, &verifier, &profile_id, &daily, &recovery, &salt1).unwrap();

        assert_ne!(a0, a_rec, "substituting recoveryPk must change predicted CREATE2 address");
        assert_ne!(a0, a_salt, "changing salt must change predicted CREATE2 address");
        assert_eq!(bytes_to_hex(&a0).len(), 42);
    }

    #[test]
    fn predict_vault_matches_solidity_pq_vault_factory_byte_for_byte() {
        let factory = first_release_factory_bytes();
        let verifier = first_release_verifier_bytes();
        let profile_id = derive_first_release_profile_id();
        let mut daily = [0u8; 32];
        daily[30] = 0x11;
        daily[31] = 0x11;
        let mut recovery = [0u8; 32];
        recovery[30] = 0x22;
        recovery[31] = 0x22;
        let mut salt = [0u8; 32];
        salt[31] = 42;

        let (addr, _) =
            predict_vault_address(&factory, &verifier, &profile_id, &daily, &recovery, &salt)
                .unwrap();
        assert_eq!(
            bytes_to_hex(&addr),
            "0x574b09fb5fbaa1c9fd43068ddd9e1f1a271958e7"
        );
    }
}
