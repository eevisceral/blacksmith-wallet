/**
 * Canonical binary wire codec for BKVLT001 / BKVPK001 / BKVSE001 (W02).
 * Strict bounds, no representation aliases, no trailing bytes, no overflow.
 */

import { keccak256 } from '../onchain-ui/keccak.mjs';
import {
  CHANGE_MASK,
  DOMAIN_OP_ID,
  DOMAIN_PENDING_ID,
  MAGIC_OP,
  MAGIC_POSSESSION,
  MAGIC_SETUP,
  OP_KIND,
  ROLE,
  SIZES,
  TIMING,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from './constants.mjs';

const ENC = new TextEncoder();
const DEC = new TextDecoder('ascii', { fatal: true });

const U48_MAX = (1n << 48n) - 1n;
const U64_MAX = (1n << 64n) - 1n;
const U256_MAX = (1n << 256n) - 1n;

export class ProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProtocolError';
    this.code = code;
  }
}

export function bytesToHex(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new ProtocolError('INVALID_BYTES', 'Expected Uint8Array');
  }
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex, expectedLen = null) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]*$/.test(hex)) {
    throw new ProtocolError('INVALID_HEX', 'Expected 0x-prefixed hex string');
  }
  const body = hex.slice(2);
  if (body.length % 2 !== 0) {
    throw new ProtocolError('INVALID_HEX', 'Hex string must have even length');
  }
  const len = body.length / 2;
  if (expectedLen !== null && len !== expectedLen) {
    throw new ProtocolError('INVALID_LENGTH', `Expected ${expectedLen} bytes, got ${len}`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number.parseInt(body.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function normalizeAddress(addr) {
  const bytes = hexToBytes(addr, SIZES.ADDRESS_LEN);
  return bytesToHex(bytes);
}

export function normalizeBytes32(val) {
  const bytes = hexToBytes(val, SIZES.BYTES32_LEN);
  return bytesToHex(bytes);
}

function toBigIntUint(value, max, label) {
  let n;
  if (typeof value === 'bigint') {
    n = value;
  } else if (typeof value === 'number') {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value) || value < 0) {
      throw new ProtocolError('INVALID_UINT', `${label} must be a non-negative safe integer`);
    }
    n = BigInt(value);
  } else if (typeof value === 'string') {
    if (!/^(0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/.test(value)) {
      throw new ProtocolError('INVALID_UINT', `${label} must be canonical integer string`);
    }
    n = BigInt(value);
  } else {
    throw new ProtocolError('INVALID_UINT', `${label} must be bigint, safe integer, or canonical string`);
  }
  if (n < 0n || n > max) {
    throw new ProtocolError('UINT_OVERFLOW', `${label} out of range [0, ${max}]`);
  }
  return n;
}

function writeUintBE(buf, offset, width, value) {
  let v = value;
  for (let i = width - 1; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function readUintBE(buf, offset, width) {
  let v = 0n;
  for (let i = 0; i < width; i++) {
    v = (v << 8n) | BigInt(buf[offset + i]);
  }
  return v;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function validateWindow(opKind, validFrom, validUntil) {
  if (validFrom >= validUntil) {
    throw new ProtocolError('INVALID_WINDOW', 'validFrom must be strictly less than validUntil');
  }
  const span = validUntil - validFrom;
  const maxSpan =
    opKind === OP_KIND.PAY || opKind === OP_KIND.VOID
      ? BigInt(TIMING.ORDINARY_MAX_WINDOW_SEC)
      : BigInt(TIMING.MGMT_MAX_WINDOW_SEC);
  if (span > maxSpan) {
    throw new ProtocolError('WINDOW_TOO_LONG', `Validity window ${span}s exceeds max ${maxSpan}s for opKind ${opKind}`);
  }
}

function assertNonZeroKey(keyHex, label) {
  if (keyHex === ZERO_BYTES32) {
    throw new ProtocolError('ZERO_KEY', `${label} must be non-zero`);
  }
}

/**
 * Encode a canonical BKVLT001 operation into raw bytes.
 */
export function encodeOperation(op) {
  if (!op || typeof op !== 'object') {
    throw new ProtocolError('INVALID_OP', 'Operation must be an object');
  }
  const opKind = Number(op.opKind);
  if (!Number.isInteger(opKind) || opKind < OP_KIND.PAY || opKind > OP_KIND.CANCEL_RECOVERY) {
    throw new ProtocolError('INVALID_OP_KIND', `Unsupported opKind: ${op.opKind}`);
  }
  const chainId = toBigIntUint(op.chainId, U64_MAX, 'chainId');
  if (chainId === 0n) {
    throw new ProtocolError('INVALID_CHAIN_ID', 'chainId must be non-zero');
  }
  const vaultHex = normalizeAddress(op.vault);
  if (vaultHex === ZERO_ADDRESS) {
    throw new ProtocolError('INVALID_VAULT', 'vault address must be non-zero');
  }
  const vaultBytes = hexToBytes(vaultHex, SIZES.ADDRESS_LEN);
  const profileBytes = hexToBytes(op.profileId, SIZES.BYTES32_LEN);
  if (bytesToHex(profileBytes) === ZERO_BYTES32) {
    throw new ProtocolError('INVALID_PROFILE_ID', 'profileId must be non-zero');
  }
  const keyEpoch = toBigIntUint(op.keyEpoch, U64_MAX, 'keyEpoch');
  const sequence = toBigIntUint(op.sequence, U64_MAX, 'sequence');
  const validFrom = toBigIntUint(op.validFrom, U48_MAX, 'validFrom');
  const validUntil = toBigIntUint(op.validUntil, U48_MAX, 'validUntil');
  validateWindow(opKind, validFrom, validUntil);

  const header = new Uint8Array(SIZES.HEADER_LEN);
  header.set(ENC.encode(MAGIC_OP), 0);
  header[8] = opKind;
  writeUintBE(header, 9, 8, chainId);
  header.set(vaultBytes, 17);
  header.set(profileBytes, 37);
  writeUintBE(header, 69, 8, keyEpoch);
  writeUintBE(header, 77, 8, sequence);
  writeUintBE(header, 85, 6, validFrom);
  writeUintBE(header, 91, 6, validUntil);

  if (opKind === OP_KIND.PAY) {
    if (!Array.isArray(op.legs)) {
      throw new ProtocolError('INVALID_LEGS', 'PAY requires legs array');
    }
    const count = op.legs.length;
    if (count < SIZES.MIN_LEGS || count > SIZES.MAX_LEGS) {
      throw new ProtocolError('INVALID_LEG_COUNT', `PAY leg count must be 1..${SIZES.MAX_LEGS}, got ${count}`);
    }
    const body = new Uint8Array(1 + count * SIZES.LEG_LEN);
    body[0] = count;
    let off = 1;
    for (let i = 0; i < count; i++) {
      const leg = op.legs[i];
      if (!leg || typeof leg !== 'object') {
        throw new ProtocolError('INVALID_LEG', `Leg ${i} must be an object`);
      }
      const recipientHex = normalizeAddress(leg.recipient);
      if (recipientHex === ZERO_ADDRESS) {
        throw new ProtocolError('ZERO_RECIPIENT', `Leg ${i} recipient cannot be zero address`);
      }
      if (recipientHex === vaultHex) {
        throw new ProtocolError('SELF_RECIPIENT', `Leg ${i} recipient cannot be vault itself`);
      }
      const amount = toBigIntUint(leg.amount, U256_MAX, `legs[${i}].amount`);
      if (amount === 0n) {
        throw new ProtocolError('ZERO_AMOUNT', `Leg ${i} amount must be > 0`);
      }
      body.set(hexToBytes(recipientHex, SIZES.ADDRESS_LEN), off);
      writeUintBE(body, off + 20, 32, amount);
      off += SIZES.LEG_LEN;
    }
    return concatBytes(header, body);
  }

  if (opKind === OP_KIND.VOID) {
    return header;
  }

  if (opKind === OP_KIND.ROTATE) {
    const changeMask = Number(op.changeMask);
    if (
      !Number.isInteger(changeMask) ||
      (changeMask !== CHANGE_MASK.DAILY && changeMask !== CHANGE_MASK.RECOVERY && changeMask !== CHANGE_MASK.BOTH)
    ) {
      throw new ProtocolError('INVALID_CHANGE_MASK', `ROTATE changeMask must be 1, 2, or 3; got ${op.changeMask}`);
    }
    const newDailyPk = normalizeBytes32(op.newDailyPk);
    const newRecoveryPk = normalizeBytes32(op.newRecoveryPk);
    assertNonZeroKey(newDailyPk, 'newDailyPk');
    assertNonZeroKey(newRecoveryPk, 'newRecoveryPk');
    if (newDailyPk === newRecoveryPk) {
      throw new ProtocolError('DUPLICATE_KEYS', 'newDailyPk and newRecoveryPk must be distinct');
    }
    const body = new Uint8Array(1 + 64);
    body[0] = changeMask;
    body.set(hexToBytes(newDailyPk, 32), 1);
    body.set(hexToBytes(newRecoveryPk, 32), 33);
    return concatBytes(header, body);
  }

  if (opKind === OP_KIND.START_RECOVERY) {
    const newDailyPk = normalizeBytes32(op.newDailyPk);
    const newRecoveryPk = normalizeBytes32(op.newRecoveryPk);
    assertNonZeroKey(newDailyPk, 'newDailyPk');
    assertNonZeroKey(newRecoveryPk, 'newRecoveryPk');
    if (newDailyPk === newRecoveryPk) {
      throw new ProtocolError('DUPLICATE_KEYS', 'newDailyPk and newRecoveryPk must be distinct');
    }
    const body = new Uint8Array(64);
    body.set(hexToBytes(newDailyPk, 32), 0);
    body.set(hexToBytes(newRecoveryPk, 32), 32);
    return concatBytes(header, body);
  }

  if (opKind === OP_KIND.CANCEL_RECOVERY) {
    const pendingId = normalizeBytes32(op.pendingId);
    if (pendingId === ZERO_BYTES32) {
      throw new ProtocolError('ZERO_PENDING_ID', 'pendingId must be non-zero');
    }
    return concatBytes(header, hexToBytes(pendingId, 32));
  }

  throw new ProtocolError('INVALID_OP_KIND', `Unsupported opKind: ${opKind}`);
}

/**
 * Decode and strictly validate raw BKVLT001 bytes.
 */
export function decodeOperation(input) {
  const buf = input instanceof Uint8Array ? input : hexToBytes(input);
  if (buf.length < SIZES.HEADER_LEN || buf.length > SIZES.MAX_OP_LEN) {
    throw new ProtocolError(
      'INVALID_LENGTH',
      `Operation length ${buf.length} outside [${SIZES.HEADER_LEN}, ${SIZES.MAX_OP_LEN}]`
    );
  }
  let magic;
  try {
    magic = DEC.decode(buf.subarray(0, 8));
  } catch {
    throw new ProtocolError('INVALID_MAGIC', 'Non-ASCII magic bytes');
  }
  if (magic !== MAGIC_OP) {
    throw new ProtocolError('INVALID_MAGIC', `Expected magic ${MAGIC_OP}, got ${magic}`);
  }
  const opKind = buf[8];
  const chainId = readUintBE(buf, 9, 8);
  if (chainId === 0n) {
    throw new ProtocolError('INVALID_CHAIN_ID', 'chainId must be non-zero');
  }
  const vault = bytesToHex(buf.subarray(17, 37));
  if (vault === ZERO_ADDRESS) {
    throw new ProtocolError('INVALID_VAULT', 'vault address must be non-zero');
  }
  const profileId = bytesToHex(buf.subarray(37, 69));
  if (profileId === ZERO_BYTES32) {
    throw new ProtocolError('INVALID_PROFILE_ID', 'profileId must be non-zero');
  }
  const keyEpoch = readUintBE(buf, 69, 8);
  const sequence = readUintBE(buf, 77, 8);
  const validFrom = readUintBE(buf, 85, 6);
  const validUntil = readUintBE(buf, 91, 6);

  if (opKind < OP_KIND.PAY || opKind > OP_KIND.CANCEL_RECOVERY) {
    throw new ProtocolError('INVALID_OP_KIND', `Unknown opKind ${opKind}`);
  }
  validateWindow(opKind, validFrom, validUntil);

  const base = {
    magic,
    opKind,
    chainId,
    vault,
    profileId,
    keyEpoch,
    sequence,
    validFrom,
    validUntil,
  };

  if (opKind === OP_KIND.PAY) {
    if (buf.length < SIZES.MIN_PAY_LEN) {
      throw new ProtocolError('INVALID_LENGTH', 'Truncated PAY operation');
    }
    const count = buf[SIZES.HEADER_LEN];
    if (count < SIZES.MIN_LEGS || count > SIZES.MAX_LEGS) {
      throw new ProtocolError('INVALID_LEG_COUNT', `PAY leg count ${count} outside 1..${SIZES.MAX_LEGS}`);
    }
    const expected = SIZES.HEADER_LEN + 1 + count * SIZES.LEG_LEN;
    if (buf.length !== expected) {
      throw new ProtocolError('INVALID_LENGTH', `PAY length ${buf.length} != expected ${expected}`);
    }
    const legs = [];
    let off = SIZES.HEADER_LEN + 1;
    for (let i = 0; i < count; i++) {
      const recipient = bytesToHex(buf.subarray(off, off + 20));
      const amount = readUintBE(buf, off + 20, 32);
      if (recipient === ZERO_ADDRESS) {
        throw new ProtocolError('ZERO_RECIPIENT', `Leg ${i} recipient is zero address`);
      }
      if (recipient === vault) {
        throw new ProtocolError('SELF_RECIPIENT', `Leg ${i} recipient is vault itself`);
      }
      if (amount === 0n) {
        throw new ProtocolError('ZERO_AMOUNT', `Leg ${i} amount is zero`);
      }
      legs.push({ recipient, amount });
      off += SIZES.LEG_LEN;
    }
    return { ...base, legs };
  }

  if (opKind === OP_KIND.VOID) {
    if (buf.length !== SIZES.VOID_LEN) {
      throw new ProtocolError('INVALID_LENGTH', `VOID length ${buf.length} != ${SIZES.VOID_LEN}`);
    }
    return base;
  }

  if (opKind === OP_KIND.ROTATE) {
    if (buf.length !== SIZES.ROTATE_LEN) {
      throw new ProtocolError('INVALID_LENGTH', `ROTATE length ${buf.length} != ${SIZES.ROTATE_LEN}`);
    }
    const changeMask = buf[SIZES.HEADER_LEN];
    if (changeMask !== CHANGE_MASK.DAILY && changeMask !== CHANGE_MASK.RECOVERY && changeMask !== CHANGE_MASK.BOTH) {
      throw new ProtocolError('INVALID_CHANGE_MASK', `Invalid ROTATE changeMask ${changeMask}`);
    }
    const newDailyPk = bytesToHex(buf.subarray(SIZES.HEADER_LEN + 1, SIZES.HEADER_LEN + 33));
    const newRecoveryPk = bytesToHex(buf.subarray(SIZES.HEADER_LEN + 33, SIZES.HEADER_LEN + 65));
    assertNonZeroKey(newDailyPk, 'newDailyPk');
    assertNonZeroKey(newRecoveryPk, 'newRecoveryPk');
    if (newDailyPk === newRecoveryPk) {
      throw new ProtocolError('DUPLICATE_KEYS', 'newDailyPk and newRecoveryPk must be distinct');
    }
    return { ...base, changeMask, newDailyPk, newRecoveryPk };
  }

  if (opKind === OP_KIND.START_RECOVERY) {
    if (buf.length !== SIZES.START_RECOVERY_LEN) {
      throw new ProtocolError('INVALID_LENGTH', `START_RECOVERY length ${buf.length} != ${SIZES.START_RECOVERY_LEN}`);
    }
    const newDailyPk = bytesToHex(buf.subarray(SIZES.HEADER_LEN, SIZES.HEADER_LEN + 32));
    const newRecoveryPk = bytesToHex(buf.subarray(SIZES.HEADER_LEN + 32, SIZES.HEADER_LEN + 64));
    assertNonZeroKey(newDailyPk, 'newDailyPk');
    assertNonZeroKey(newRecoveryPk, 'newRecoveryPk');
    if (newDailyPk === newRecoveryPk) {
      throw new ProtocolError('DUPLICATE_KEYS', 'newDailyPk and newRecoveryPk must be distinct');
    }
    return { ...base, newDailyPk, newRecoveryPk };
  }

  if (opKind === OP_KIND.CANCEL_RECOVERY) {
    if (buf.length !== SIZES.CANCEL_RECOVERY_LEN) {
      throw new ProtocolError('INVALID_LENGTH', `CANCEL_RECOVERY length ${buf.length} != ${SIZES.CANCEL_RECOVERY_LEN}`);
    }
    const pendingId = bytesToHex(buf.subarray(SIZES.HEADER_LEN, SIZES.HEADER_LEN + 32));
    if (pendingId === ZERO_BYTES32) {
      throw new ProtocolError('ZERO_PENDING_ID', 'pendingId must be non-zero');
    }
    return { ...base, pendingId };
  }

  throw new ProtocolError('INVALID_OP_KIND', `Unknown opKind ${opKind}`);
}

/**
 * Encode BKVPK001 possession proof message:
 *   "BKVPK001" (8B) || role (1B: 1=daily, 2=recovery) || canonical ROTATE or START_RECOVERY bytes.
 */
export function encodePossessionMessage(role, opInput) {
  const r = Number(role);
  if (r !== ROLE.DAILY && r !== ROLE.RECOVERY) {
    throw new ProtocolError('INVALID_ROLE', `Possession role must be 1 or 2, got ${role}`);
  }
  const opBytes = opInput instanceof Uint8Array ? opInput : hexToBytes(opInput);
  const decoded = decodeOperation(opBytes);
  if (decoded.opKind !== OP_KIND.ROTATE && decoded.opKind !== OP_KIND.START_RECOVERY) {
    throw new ProtocolError('INVALID_POSSESSION_OP', 'Possession proof only applies to ROTATE or START_RECOVERY');
  }
  const prefix = new Uint8Array(SIZES.POSSESSION_PREFIX_LEN);
  prefix.set(ENC.encode(MAGIC_POSSESSION), 0);
  prefix[8] = r;
  return concatBytes(prefix, opBytes);
}

/**
 * Decode and validate a BKVPK001 possession proof message.
 */
export function decodePossessionMessage(input) {
  const buf = input instanceof Uint8Array ? input : hexToBytes(input);
  if (buf.length !== SIZES.POSSESSION_ROTATE_LEN && buf.length !== SIZES.POSSESSION_START_RECOVERY_LEN) {
    throw new ProtocolError('INVALID_LENGTH', `Unexpected possession message length ${buf.length}`);
  }
  let magic;
  try {
    magic = DEC.decode(buf.subarray(0, 8));
  } catch {
    throw new ProtocolError('INVALID_MAGIC', 'Non-ASCII magic bytes');
  }
  if (magic !== MAGIC_POSSESSION) {
    throw new ProtocolError('INVALID_MAGIC', `Expected magic ${MAGIC_POSSESSION}, got ${magic}`);
  }
  const role = buf[8];
  if (role !== ROLE.DAILY && role !== ROLE.RECOVERY) {
    throw new ProtocolError('INVALID_ROLE', `Invalid possession role ${role}`);
  }
  const opBytes = buf.subarray(9);
  const operation = decodeOperation(opBytes);
  if (operation.opKind !== OP_KIND.ROTATE && operation.opKind !== OP_KIND.START_RECOVERY) {
    throw new ProtocolError('INVALID_POSSESSION_OP', 'Possession proof must wrap ROTATE or START_RECOVERY');
  }
  return { magic, role, opBytes: new Uint8Array(opBytes), operation };
}

/**
 * Encode BKVSE001 local device enrollment / setup challenge message (never accepted onchain).
 *   "BKVSE001" (8B) || chainId (8B) || factory (20B) || profileId (32B) ||
 *   vault (20B) || dailyPk (32B) || recoveryPk (32B) || challenge (32B) || role (1B)
 */
export function encodeSetupChallenge(params) {
  if (!params || typeof params !== 'object') {
    throw new ProtocolError('INVALID_SETUP', 'Setup challenge params must be an object');
  }
  const chainId = toBigIntUint(params.chainId, U64_MAX, 'chainId');
  if (chainId === 0n) throw new ProtocolError('INVALID_CHAIN_ID', 'chainId must be non-zero');
  const factory = normalizeAddress(params.factory);
  if (factory === ZERO_ADDRESS) throw new ProtocolError('INVALID_FACTORY', 'factory must be non-zero');
  const profileId = normalizeBytes32(params.profileId);
  if (profileId === ZERO_BYTES32) throw new ProtocolError('INVALID_PROFILE_ID', 'profileId must be non-zero');
  const vault = normalizeAddress(params.vault);
  if (vault === ZERO_ADDRESS) throw new ProtocolError('INVALID_VAULT', 'vault must be non-zero');
  const dailyPk = normalizeBytes32(params.dailyPk);
  const recoveryPk = normalizeBytes32(params.recoveryPk);
  assertNonZeroKey(dailyPk, 'dailyPk');
  assertNonZeroKey(recoveryPk, 'recoveryPk');
  if (dailyPk === recoveryPk) throw new ProtocolError('DUPLICATE_KEYS', 'dailyPk and recoveryPk must be distinct');
  const challenge = normalizeBytes32(params.challenge);
  if (challenge === ZERO_BYTES32) throw new ProtocolError('ZERO_CHALLENGE', 'challenge must be non-zero');
  const role = Number(params.role);
  if (role !== ROLE.DAILY && role !== ROLE.RECOVERY) {
    throw new ProtocolError('INVALID_ROLE', `Setup role must be 1 or 2, got ${params.role}`);
  }

  const out = new Uint8Array(SIZES.SETUP_LEN);
  out.set(ENC.encode(MAGIC_SETUP), 0);
  writeUintBE(out, 8, 8, chainId);
  out.set(hexToBytes(factory, 20), 16);
  out.set(hexToBytes(profileId, 32), 36);
  out.set(hexToBytes(vault, 20), 68);
  out.set(hexToBytes(dailyPk, 32), 88);
  out.set(hexToBytes(recoveryPk, 32), 120);
  out.set(hexToBytes(challenge, 32), 152);
  out[184] = role;
  return out;
}

/**
 * Decode and validate BKVSE001 setup challenge bytes.
 */
export function decodeSetupChallenge(input) {
  const buf = input instanceof Uint8Array ? input : hexToBytes(input);
  if (buf.length !== SIZES.SETUP_LEN) {
    throw new ProtocolError('INVALID_LENGTH', `Setup challenge length ${buf.length} != ${SIZES.SETUP_LEN}`);
  }
  let magic;
  try {
    magic = DEC.decode(buf.subarray(0, 8));
  } catch {
    throw new ProtocolError('INVALID_MAGIC', 'Non-ASCII magic bytes');
  }
  if (magic !== MAGIC_SETUP) {
    throw new ProtocolError('INVALID_MAGIC', `Expected magic ${MAGIC_SETUP}, got ${magic}`);
  }
  const chainId = readUintBE(buf, 8, 8);
  if (chainId === 0n) throw new ProtocolError('INVALID_CHAIN_ID', 'chainId must be non-zero');
  const factory = bytesToHex(buf.subarray(16, 36));
  if (factory === ZERO_ADDRESS) throw new ProtocolError('INVALID_FACTORY', 'factory must be non-zero');
  const profileId = bytesToHex(buf.subarray(36, 68));
  if (profileId === ZERO_BYTES32) throw new ProtocolError('INVALID_PROFILE_ID', 'profileId must be non-zero');
  const vault = bytesToHex(buf.subarray(68, 88));
  if (vault === ZERO_ADDRESS) throw new ProtocolError('INVALID_VAULT', 'vault must be non-zero');
  const dailyPk = bytesToHex(buf.subarray(88, 120));
  const recoveryPk = bytesToHex(buf.subarray(120, 152));
  assertNonZeroKey(dailyPk, 'dailyPk');
  assertNonZeroKey(recoveryPk, 'recoveryPk');
  if (dailyPk === recoveryPk) throw new ProtocolError('DUPLICATE_KEYS', 'dailyPk and recoveryPk must be distinct');
  const challenge = bytesToHex(buf.subarray(152, 184));
  if (challenge === ZERO_BYTES32) throw new ProtocolError('ZERO_CHALLENGE', 'challenge must be non-zero');
  const role = buf[184];
  if (role !== ROLE.DAILY && role !== ROLE.RECOVERY) {
    throw new ProtocolError('INVALID_ROLE', `Invalid setup role ${role}`);
  }
  return { magic, chainId, factory, profileId, vault, dailyPk, recoveryPk, challenge, role };
}

/**
 * Domain-separated operation ID: keccak256("BKVLT001:OPID" || opBytes).
 */
export function computeOperationId(opInput) {
  const opBytes = opInput instanceof Uint8Array ? opInput : hexToBytes(opInput);
  decodeOperation(opBytes);
  return keccak256(concatBytes(ENC.encode(DOMAIN_OP_ID), opBytes));
}

/**
 * Domain-separated recovery pendingId:
 *   keccak256("BKVLT001:PEND" || vault(20B) || startEpoch(8B) || startSeq(8B) || opBytes).
 */
export function computePendingId(vault, startEpoch, startSeq, opInput) {
  const opBytes = opInput instanceof Uint8Array ? opInput : hexToBytes(opInput);
  const decoded = decodeOperation(opBytes);
  if (decoded.opKind !== OP_KIND.START_RECOVERY) {
    throw new ProtocolError('INVALID_OP_KIND', 'pendingId requires START_RECOVERY operation');
  }
  const vaultBytes = hexToBytes(normalizeAddress(vault), 20);
  const epochBuf = new Uint8Array(8);
  const seqBuf = new Uint8Array(8);
  writeUintBE(epochBuf, 0, 8, toBigIntUint(startEpoch, U64_MAX, 'startEpoch'));
  writeUintBE(seqBuf, 0, 8, toBigIntUint(startSeq, U64_MAX, 'startSeq'));
  return keccak256(concatBytes(ENC.encode(DOMAIN_PENDING_ID), vaultBytes, epochBuf, seqBuf, opBytes));
}

/**
 * Key fingerprint: keccak256(pk32).
 */
export function computeKeyFingerprint(pkHex) {
  const pkBytes = hexToBytes(pkHex, SIZES.PK_LEN);
  return keccak256(pkBytes);
}

/**
 * Build the required BKVPK001 possession-proof messages for a ROTATE or START_RECOVERY operation.
 */
export function buildPossessionMessages(op, opBytes) {
  const out = [];
  if (op.opKind === OP_KIND.ROTATE) {
    if (op.changeMask & CHANGE_MASK.DAILY) {
      out.push({ role: ROLE.DAILY, messageHex: bytesToHex(encodePossessionMessage(ROLE.DAILY, opBytes)) });
    }
    if (op.changeMask & CHANGE_MASK.RECOVERY) {
      out.push({ role: ROLE.RECOVERY, messageHex: bytesToHex(encodePossessionMessage(ROLE.RECOVERY, opBytes)) });
    }
  } else if (op.opKind === OP_KIND.START_RECOVERY) {
    out.push({ role: ROLE.DAILY, messageHex: bytesToHex(encodePossessionMessage(ROLE.DAILY, opBytes)) });
    out.push({ role: ROLE.RECOVERY, messageHex: bytesToHex(encodePossessionMessage(ROLE.RECOVERY, opBytes)) });
  }
  return out;
}

/**
 * Required signature count for a decoded canonical operation.
 */
export function expectedSignatureCount(decodedOp) {
  if (decodedOp.opKind === OP_KIND.PAY || decodedOp.opKind === OP_KIND.VOID || decodedOp.opKind === OP_KIND.CANCEL_RECOVERY) {
    return 1;
  }
  if (decodedOp.opKind === OP_KIND.START_RECOVERY) {
    return 3; // current recovery + new daily possession + new recovery possession
  }
  if (decodedOp.opKind === OP_KIND.ROTATE) {
    const pos = decodedOp.changeMask === CHANGE_MASK.BOTH ? 2 : 1;
    return 2 + pos; // current daily + current recovery + 1 or 2 possession proofs
  }
  throw new ProtocolError('INVALID_OP_KIND', `Unknown opKind ${decodedOp.opKind}`);
}
