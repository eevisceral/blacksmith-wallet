/**
 * Deterministic golden vector generator for BKVLT001 / BKVPK001 / BKVSE001 (W02 / T02).
 * Outputs pq-protocol/vectors/canonical-v1.json for cross-implementation verification
 * across JS/MJS, Solidity (contracts-pq), and Rust (signer/).
 */

import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  bytesToHex,
  computeKeyFingerprint,
  computeOperationId,
  computePendingId,
  encodeOperation,
  encodePossessionMessage,
  encodeSetupChallenge,
  hexToBytes,
} from '../codec.mjs';
import { CHANGE_MASK, ETHEREUM_L1_CHAIN_ID, OP_KIND, ROLE } from '../constants.mjs';
import { FIRST_RELEASE_PROFILE_ID, FIRST_RELEASE_PROFILE_SPEC } from '../manifest.mjs';

const VAULT = '0x1111111111111111111111111111111111111111';
const FACTORY = '0x2222222222222222222222222222222222222222';
const RECIPIENTS = [
  '0x3333333333333333333333333333333333333333',
  '0x4444444444444444444444444444444444444444',
  '0x5555555555555555555555555555555555555555',
  '0x6666666666666666666666666666666666666666',
  '0x7777777777777777777777777777777777777777',
  '0x8888888888888888888888888888888888888888',
  '0x9999999999999999999999999999999999999999',
  '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
];

const PK_DAILY_1 = '0x' + '11'.repeat(32);
const PK_RECOVERY_1 = '0x' + '22'.repeat(32);
const PK_DAILY_2 = '0x' + '33'.repeat(32);
const PK_RECOVERY_2 = '0x' + '44'.repeat(32);
const CHALLENGE_1 = '0x' + '55'.repeat(32);

const BASE_TIME = 1_800_000_000n;

function makeOp(fields) {
  const bytes = encodeOperation(fields);
  return {
    fields: Object.fromEntries(
      Object.entries(fields).map(([k, v]) => [
        k,
        typeof v === 'bigint'
          ? v.toString()
          : Array.isArray(v)
            ? v.map((leg) => ({ recipient: leg.recipient, amount: leg.amount.toString() }))
            : v,
      ])
    ),
    hex: bytesToHex(bytes),
    byteLength: bytes.length,
    operationId: computeOperationId(bytes),
  };
}

const paySingle = makeOp({
  opKind: OP_KIND.PAY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 900n,
  legs: [{ recipient: RECIPIENTS[0], amount: 1_000_000_000_000_000_000n }],
});

const payMaxBatch = makeOp({
  opKind: OP_KIND.PAY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 1n,
  sequence: 7n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 3600n,
  legs: RECIPIENTS.map((recipient, i) => ({
    recipient,
    amount: BigInt(i + 1) * 100_000_000_000_000_000n,
  })),
});

const voidOp = makeOp({
  opKind: OP_KIND.VOID,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 900n,
});

const rotateDaily = makeOp({
  opKind: OP_KIND.ROTATE,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  changeMask: CHANGE_MASK.DAILY,
  newDailyPk: PK_DAILY_2,
  newRecoveryPk: PK_RECOVERY_1,
});

const rotateRecovery = makeOp({
  opKind: OP_KIND.ROTATE,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 1n,
  sequence: 1n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  changeMask: CHANGE_MASK.RECOVERY,
  newDailyPk: PK_DAILY_2,
  newRecoveryPk: PK_RECOVERY_2,
});

const rotateBoth = makeOp({
  opKind: OP_KIND.ROTATE,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 2n,
  sequence: 2n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 604800n,
  changeMask: CHANGE_MASK.BOTH,
  newDailyPk: PK_DAILY_1,
  newRecoveryPk: PK_RECOVERY_1,
});

const startRecovery = makeOp({
  opKind: OP_KIND.START_RECOVERY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  newDailyPk: PK_DAILY_2,
  newRecoveryPk: PK_RECOVERY_2,
});

const computedPendingId = computePendingId(VAULT, 1n, 0n, startRecovery.hex);

const cancelRecovery = makeOp({
  opKind: OP_KIND.CANCEL_RECOVERY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: VAULT,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 1n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  pendingId: computedPendingId,
});

const possessionRotateDaily = encodePossessionMessage(ROLE.DAILY, rotateBoth.hex);
const possessionRotateRecovery = encodePossessionMessage(ROLE.RECOVERY, rotateBoth.hex);
const possessionStartDaily = encodePossessionMessage(ROLE.DAILY, startRecovery.hex);
const possessionStartRecovery = encodePossessionMessage(ROLE.RECOVERY, startRecovery.hex);

const setupDaily = encodeSetupChallenge({
  chainId: ETHEREUM_L1_CHAIN_ID,
  factory: FACTORY,
  profileId: FIRST_RELEASE_PROFILE_ID,
  vault: VAULT,
  dailyPk: PK_DAILY_1,
  recoveryPk: PK_RECOVERY_1,
  challenge: CHALLENGE_1,
  role: ROLE.DAILY,
});

function mutateByte(hex, index, newVal) {
  const b = hexToBytes(hex);
  b[index] = newVal;
  return bytesToHex(b);
}

function appendByte(hex, extra) {
  const b = hexToBytes(hex);
  const out = new Uint8Array(b.length + 1);
  out.set(b, 0);
  out[b.length] = extra;
  return bytesToHex(out);
}

const negativeOperations = [
  { name: 'bad_magic_version', hex: mutateByte(voidOp.hex, 7, 0x32), expectedError: 'INVALID_MAGIC' },
  { name: 'bad_op_kind_0', hex: mutateByte(voidOp.hex, 8, 0), expectedError: 'INVALID_OP_KIND' },
  { name: 'bad_op_kind_6', hex: mutateByte(voidOp.hex, 8, 6), expectedError: 'INVALID_OP_KIND' },
  { name: 'trailing_byte_void', hex: appendByte(voidOp.hex, 0x00), expectedError: 'INVALID_LENGTH' },
  { name: 'trailing_byte_pay', hex: appendByte(paySingle.hex, 0x00), expectedError: 'INVALID_LENGTH' },
  { name: 'truncated_header', hex: voidOp.hex.slice(0, 2 + 96 * 2), expectedError: 'INVALID_LENGTH' },
  { name: 'zero_chain_id', hex: mutateByte(voidOp.hex, 16, 0), expectedError: 'INVALID_CHAIN_ID' },
  { name: 'zero_leg_count', hex: mutateByte(paySingle.hex, 97, 0), expectedError: 'INVALID_LEG_COUNT' },
  { name: 'nine_legs_overflow', hex: mutateByte(payMaxBatch.hex, 97, 9), expectedError: 'INVALID_LEG_COUNT' },
  { name: 'rotate_mask_0', hex: mutateByte(rotateBoth.hex, 97, 0), expectedError: 'INVALID_CHANGE_MASK' },
  { name: 'rotate_mask_4', hex: mutateByte(rotateBoth.hex, 97, 4), expectedError: 'INVALID_CHANGE_MASK' },
  {
    name: 'window_zero_width',
    hex: (() => {
      const b = hexToBytes(voidOp.hex);
      b.set(b.subarray(85, 91), 91);
      return bytesToHex(b);
    })(),
    expectedError: 'INVALID_WINDOW',
  },
  {
    name: 'ordinary_window_exceeds_1h',
    hex: (() => {
      const b = hexToBytes(voidOp.hex);
      const from = BASE_TIME;
      const until = from + 3601n;
      let v = until;
      for (let i = 5; i >= 0; i--) {
        b[91 + i] = Number(v & 0xffn);
        v >>= 8n;
      }
      return bytesToHex(b);
    })(),
    expectedError: 'WINDOW_TOO_LONG',
  },
  {
    name: 'mgmt_window_exceeds_7d',
    hex: (() => {
      const b = hexToBytes(rotateBoth.hex);
      const until = BASE_TIME + 604801n;
      let v = until;
      for (let i = 5; i >= 0; i--) {
        b[91 + i] = Number(v & 0xffn);
        v >>= 8n;
      }
      return bytesToHex(b);
    })(),
    expectedError: 'WINDOW_TOO_LONG',
  },
  {
    name: 'pay_zero_recipient',
    hex: (() => {
      const b = hexToBytes(paySingle.hex);
      b.fill(0, 98, 118);
      return bytesToHex(b);
    })(),
    expectedError: 'ZERO_RECIPIENT',
  },
  {
    name: 'pay_self_recipient',
    hex: (() => {
      const b = hexToBytes(paySingle.hex);
      b.set(hexToBytes(VAULT, 20), 98);
      return bytesToHex(b);
    })(),
    expectedError: 'SELF_RECIPIENT',
  },
  {
    name: 'pay_zero_amount',
    hex: (() => {
      const b = hexToBytes(paySingle.hex);
      b.fill(0, 118, 150);
      return bytesToHex(b);
    })(),
    expectedError: 'ZERO_AMOUNT',
  },
  {
    name: 'start_recovery_duplicate_keys',
    hex: (() => {
      const b = hexToBytes(startRecovery.hex);
      b.set(b.subarray(97, 129), 129);
      return bytesToHex(b);
    })(),
    expectedError: 'DUPLICATE_KEYS',
  },
  {
    name: 'cancel_zero_pending_id',
    hex: (() => {
      const b = hexToBytes(cancelRecovery.hex);
      b.fill(0, 97, 129);
      return bytesToHex(b);
    })(),
    expectedError: 'ZERO_PENDING_ID',
  },
];

const vectors = {
  version: 'BKVLT001',
  profileSpec: FIRST_RELEASE_PROFILE_SPEC,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keys: {
    daily1: { pk: PK_DAILY_1, fingerprint: computeKeyFingerprint(PK_DAILY_1) },
    recovery1: { pk: PK_RECOVERY_1, fingerprint: computeKeyFingerprint(PK_RECOVERY_1) },
    daily2: { pk: PK_DAILY_2, fingerprint: computeKeyFingerprint(PK_DAILY_2) },
    recovery2: { pk: PK_RECOVERY_2, fingerprint: computeKeyFingerprint(PK_RECOVERY_2) },
  },
  operations: {
    paySingle,
    payMaxBatch,
    voidOp,
    rotateDaily,
    rotateRecovery,
    rotateBoth,
    startRecovery,
    cancelRecovery,
  },
  derived: {
    startRecoveryPendingId: computedPendingId,
  },
  possession: {
    rotateDaily: { hex: bytesToHex(possessionRotateDaily), byteLength: possessionRotateDaily.length, role: ROLE.DAILY },
    rotateRecovery: {
      hex: bytesToHex(possessionRotateRecovery),
      byteLength: possessionRotateRecovery.length,
      role: ROLE.RECOVERY,
    },
    startDaily: { hex: bytesToHex(possessionStartDaily), byteLength: possessionStartDaily.length, role: ROLE.DAILY },
    startRecovery: {
      hex: bytesToHex(possessionStartRecovery),
      byteLength: possessionStartRecovery.length,
      role: ROLE.RECOVERY,
    },
  },
  setup: {
    daily: { hex: bytesToHex(setupDaily), byteLength: setupDaily.length, role: ROLE.DAILY },
  },
  negativeOperations,
};

const outPath = join(dirname(fileURLToPath(import.meta.url)), 'canonical-v1.json');
writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n');
console.log(`wrote ${outPath} (profileId=${FIRST_RELEASE_PROFILE_ID})`);
