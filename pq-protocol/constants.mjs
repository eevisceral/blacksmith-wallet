/**
 * Canonical protocol constants for Blacksmith Post-Quantum Protected Accounts (W02).
 * Zero runtime dependencies; shared by onchain-ui/, mcp/, and test harnesses.
 */

export const PROTOCOL_VERSION = 'BKVLT001';
export const MAGIC_OP = 'BKVLT001';
export const MAGIC_POSSESSION = 'BKVPK001';
export const MAGIC_SETUP = 'BKVSE001';

export const DOMAIN_OP_ID = 'BKVLT001:OPID';
export const DOMAIN_PENDING_ID = 'BKVLT001:PEND';
export const DOMAIN_PROFILE_ID = 'BKVLT001:PROF';

export const OP_KIND = Object.freeze({
  PAY: 1,
  VOID: 2,
  ROTATE: 3,
  START_RECOVERY: 4,
  CANCEL_RECOVERY: 5,
});

export const OP_KIND_NAME = Object.freeze({
  1: 'PAY',
  2: 'VOID',
  3: 'ROTATE',
  4: 'START_RECOVERY',
  5: 'CANCEL_RECOVERY',
});

export const ROLE = Object.freeze({
  DAILY: 1,
  RECOVERY: 2,
});

export const CHANGE_MASK = Object.freeze({
  DAILY: 1,
  RECOVERY: 2,
  BOTH: 3,
});

export const SIZES = Object.freeze({
  MAGIC_LEN: 8,
  HEADER_LEN: 97,
  ADDRESS_LEN: 20,
  BYTES32_LEN: 32,
  PK_LEN: 32,
  SIG_LEN: 7856,
  MAX_LEGS: 8,
  MIN_LEGS: 1,
  LEG_LEN: 52,
  MIN_PAY_LEN: 97 + 1 + 52, // 150
  MAX_PAY_LEN: 97 + 1 + 8 * 52, // 514
  VOID_LEN: 97,
  ROTATE_LEN: 97 + 1 + 32 + 32, // 162
  START_RECOVERY_LEN: 97 + 32 + 32, // 161
  CANCEL_RECOVERY_LEN: 97 + 32, // 129
  MAX_OP_LEN: 514,
  POSSESSION_PREFIX_LEN: 9, // 8B BKVPK001 + 1B role
  POSSESSION_ROTATE_LEN: 9 + 162, // 171
  POSSESSION_START_RECOVERY_LEN: 9 + 161, // 170
  MAX_POSSESSION_LEN: 171,
  SETUP_LEN: 8 + 8 + 20 + 32 + 20 + 32 + 32 + 32 + 1, // 185
});

export const TIMING = Object.freeze({
  ORDINARY_DEFAULT_WINDOW_SEC: 900, // 15 minutes
  ORDINARY_MAX_WINDOW_SEC: 3600, // 1 hour
  MGMT_DEFAULT_WINDOW_SEC: 86400, // 24 hours
  MGMT_MAX_WINDOW_SEC: 604800, // 7 days
  // Locked Decision D6: [start + 48h, start + 48h + 7d)
  RECOVERY_DELAY_SEC: 172800, // 48 hours
  RECOVERY_FINALIZE_WINDOW_SEC: 604800, // 7 days after eligibility
  SIGNING_FRESHNESS_MAX_SEC: 120, // 2 minutes default signing freshness
});

export const GAS_BOUNDS = Object.freeze({
  EIP7825_TX_GAS_CAP: 16_777_216n,
  EIP7825_70PCT_CEILING: 11_744_051n, // floor(0.70 * 16_777_216)
  BUDGET_ORDINARY_GAS: 5_000_000n,
  BUDGET_HEAVY_GAS: 10_000_000n,
  BUDGET_DEPLOY_GAS: 11_744_051n, // min(12_000_000, floor(0.70 * 16_777_216))
  RECIPIENT_CALL_GAS: 30_000n,
  EIP7623_FLOOR_NONZERO_BYTE: 40n,
  EIP7623_FLOOR_ZERO_BYTE: 10n,
  TX_BASE_GAS: 21_000n,
});

/**
 * Exact per-selector ABI calldata byte ceilings (selector + head + padded tails).
 */
export const ABI_CALLDATA_CEILINGS = Object.freeze({
  pay: 8_548,
  voidOp: 8_132,
  rotate: 32_068,
  startRecovery: 24_068,
  cancelRecovery: 8_164,
  finalizeRecovery: 36,
  expireRecovery: 36,
});

/**
 * Transport envelope JSON size ceilings (UTF-8 bytes, including hex overhead).
 */
export const TRANSPORT_LIMITS = Object.freeze({
  UNSIGNED_INTENT_MAX_BYTES: 8 * 1024,
  SIGNED_ENVELOPE_MAX_BYTES: 96 * 1024,
  ACCOUNT_DESCRIPTOR_MAX_BYTES: 16 * 1024,
});

export const ETHEREUM_L1_CHAIN_ID = 1n;
export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const ZERO_BYTES32 = '0x0000000000000000000000000000000000000000000000000000000000000000';
