//! Canonical protocol constants for Blacksmith Post-Quantum Protected Accounts (W02).

pub const PROTOCOL_VERSION: &str = "BKVLT001";
pub const MAGIC_OP: &[u8; 8] = b"BKVLT001";
pub const MAGIC_POSSESSION: &[u8; 8] = b"BKVPK001";
pub const MAGIC_SETUP: &[u8; 8] = b"BKVSE001";

pub const DOMAIN_OP_ID: &[u8] = b"BKVLT001:OPID";
pub const DOMAIN_PENDING_ID: &[u8] = b"BKVLT001:PEND";
pub const DOMAIN_PROFILE_ID: &[u8] = b"BKVLT001:PROF";

pub const HEADER_LEN: usize = 97;
pub const ADDRESS_LEN: usize = 20;
pub const BYTES32_LEN: usize = 32;
pub const PK_LEN: usize = 32;
pub const SK_LEN: usize = 64;
pub const SEED_LEN: usize = 48;
pub const SIG_LEN: usize = 7_856;

pub const MIN_LEGS: usize = 1;
pub const MAX_LEGS: usize = 8;
pub const LEG_LEN: usize = 52;
pub const MIN_PAY_LEN: usize = HEADER_LEN + 1 + LEG_LEN; // 150
pub const MAX_PAY_LEN: usize = HEADER_LEN + 1 + MAX_LEGS * LEG_LEN; // 514
pub const VOID_LEN: usize = HEADER_LEN; // 97
pub const ROTATE_LEN: usize = HEADER_LEN + 1 + 32 + 32; // 162
pub const START_RECOVERY_LEN: usize = HEADER_LEN + 32 + 32; // 161
pub const CANCEL_RECOVERY_LEN: usize = HEADER_LEN + 32; // 129
pub const MAX_OP_LEN: usize = 514;

pub const POSSESSION_PREFIX_LEN: usize = 9;
pub const POSSESSION_ROTATE_LEN: usize = POSSESSION_PREFIX_LEN + ROTATE_LEN; // 171
pub const POSSESSION_START_RECOVERY_LEN: usize = POSSESSION_PREFIX_LEN + START_RECOVERY_LEN; // 170
pub const MAX_POSSESSION_LEN: usize = 171;
pub const SETUP_LEN: usize = 8 + 8 + 20 + 32 + 20 + 32 + 32 + 32 + 1; // 185

pub const ORDINARY_DEFAULT_WINDOW_SEC: u64 = 900;
pub const ORDINARY_MAX_WINDOW_SEC: u64 = 3_600;
pub const MGMT_DEFAULT_WINDOW_SEC: u64 = 86_400;
pub const MGMT_MAX_WINDOW_SEC: u64 = 604_800;
pub const RECOVERY_DELAY_SEC: u64 = 172_800; // 48 hours
pub const RECOVERY_FINALIZE_WINDOW_SEC: u64 = 604_800; // 7 days
pub const SIGNING_FRESHNESS_MAX_SEC: u64 = 120; // 2 minutes

pub const UNSIGNED_INTENT_MAX_BYTES: usize = 8 * 1024;
pub const SIGNED_ENVELOPE_MAX_BYTES: usize = 96 * 1024;
pub const ACCOUNT_DESCRIPTOR_MAX_BYTES: usize = 16 * 1024;

pub const ETHEREUM_L1_CHAIN_ID: u64 = 1;
pub const ETHEREUM_L1_GENESIS_HASH: &str =
    "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3";

pub const U48_MAX: u64 = (1u64 << 48) - 1;
