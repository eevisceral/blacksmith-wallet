/**
 * PQVault & PQVaultFactory ABI selectors, encoders, and EIP-7623 / ceiling helpers (W02).
 */

import { keccak256 } from '../onchain-ui/keccak.mjs';
import { ABI_CALLDATA_CEILINGS, GAS_BOUNDS, SIZES } from './constants.mjs';
import { ProtocolError, bytesToHex, hexToBytes, normalizeBytes32 } from './codec.mjs';

const ENC = new TextEncoder();

export function selectorOf(signature) {
  return keccak256(ENC.encode(signature)).slice(0, 10);
}

export const VAULT_SELECTORS = Object.freeze({
  pay: selectorOf('pay(bytes,bytes)'),
  voidOp: selectorOf('voidOp(bytes,bytes)'),
  rotate: selectorOf('rotate(bytes,bytes,bytes,bytes[])'),
  startRecovery: selectorOf('startRecovery(bytes,bytes,bytes,bytes)'),
  cancelRecovery: selectorOf('cancelRecovery(bytes,bytes)'),
  finalizeRecovery: selectorOf('finalizeRecovery(bytes32)'),
  expireRecovery: selectorOf('expireRecovery(bytes32)'),
  vaultState: selectorOf('vaultState()'),
  pendingRecovery: selectorOf('pendingRecovery()'),
  verifier: selectorOf('verifier()'),
  profileId: selectorOf('profileId()'),
});

export const FACTORY_SELECTORS = Object.freeze({
  createVault: selectorOf('createVault(bytes32,bytes32,bytes32)'),
  predictVault: selectorOf('predictVault(bytes32,bytes32,bytes32)'),
  verifier: selectorOf('verifier()'),
  profileId: selectorOf('profileId()'),
});

function wordFromBigInt(n) {
  const out = new Uint8Array(32);
  let v = BigInt(n);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function pad32(bytes) {
  const rem = bytes.length % 32;
  if (rem === 0) return bytes;
  const out = new Uint8Array(bytes.length + (32 - rem));
  out.set(bytes, 0);
  return out;
}

function encodeDynamicBytes(bytes) {
  const len = wordFromBigInt(bytes.length);
  const padded = pad32(bytes);
  const out = new Uint8Array(32 + padded.length);
  out.set(len, 0);
  out.set(padded, 32);
  return out;
}

function concat(...arrays) {
  let len = 0;
  for (const a of arrays) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function toBytes(v) {
  return v instanceof Uint8Array ? v : hexToBytes(v);
}

function assertSigLen(sig, label) {
  if (sig.length !== SIZES.SIG_LEN) {
    throw new ProtocolError('INVALID_SIG_LEN', `${label} must be ${SIZES.SIG_LEN} bytes, got ${sig.length}`);
  }
}

function assertCalldataCeiling(method, calldata) {
  const max = ABI_CALLDATA_CEILINGS[method];
  if (calldata.length > max) {
    throw new ProtocolError('CALLDATA_TOO_LARGE', `${method} calldata ${calldata.length}B exceeds ceiling ${max}B`);
  }
}

function encodeTwoBytesCall(method, op, sig) {
  const opB = toBytes(op);
  const sigB = toBytes(sig);
  assertSigLen(sigB, 'signature');
  const tail0 = encodeDynamicBytes(opB);
  const tail1 = encodeDynamicBytes(sigB);
  const head = concat(wordFromBigInt(64), wordFromBigInt(64 + tail0.length));
  const calldata = concat(hexToBytes(VAULT_SELECTORS[method], 4), head, tail0, tail1);
  assertCalldataCeiling(method, calldata);
  return bytesToHex(calldata);
}

export function encodePayCall(op, dailySig) {
  return encodeTwoBytesCall('pay', op, dailySig);
}

export function encodeVoidCall(op, dailySig) {
  return encodeTwoBytesCall('voidOp', op, dailySig);
}

export function encodeCancelRecoveryCall(op, recoverySig) {
  return encodeTwoBytesCall('cancelRecovery', op, recoverySig);
}

export function encodeStartRecoveryCall(op, recoverySig, newDailyProof, newRecoveryProof) {
  const opB = toBytes(op);
  const rSig = toBytes(recoverySig);
  const dProof = toBytes(newDailyProof);
  const rProof = toBytes(newRecoveryProof);
  assertSigLen(rSig, 'recoverySig');
  assertSigLen(dProof, 'newDailyProof');
  assertSigLen(rProof, 'newRecoveryProof');
  const t0 = encodeDynamicBytes(opB);
  const t1 = encodeDynamicBytes(rSig);
  const t2 = encodeDynamicBytes(dProof);
  const t3 = encodeDynamicBytes(rProof);
  const o0 = 128;
  const o1 = o0 + t0.length;
  const o2 = o1 + t1.length;
  const o3 = o2 + t2.length;
  const head = concat(wordFromBigInt(o0), wordFromBigInt(o1), wordFromBigInt(o2), wordFromBigInt(o3));
  const calldata = concat(hexToBytes(VAULT_SELECTORS.startRecovery, 4), head, t0, t1, t2, t3);
  assertCalldataCeiling('startRecovery', calldata);
  return bytesToHex(calldata);
}

export function encodeRotateCall(op, dailySig, recoverySig, possessionSigs) {
  const opB = toBytes(op);
  const dSig = toBytes(dailySig);
  const rSig = toBytes(recoverySig);
  assertSigLen(dSig, 'dailySig');
  assertSigLen(rSig, 'recoverySig');
  if (!Array.isArray(possessionSigs) || possessionSigs.length < 1 || possessionSigs.length > 2) {
    throw new ProtocolError('INVALID_POSSESSION_COUNT', 'ROTATE requires 1 or 2 possession signatures');
  }
  const pTails = possessionSigs.map((s, idx) => {
    const b = toBytes(s);
    assertSigLen(b, `possessionSigs[${idx}]`);
    return encodeDynamicBytes(b);
  });
  // ABI encode bytes[] array: length word + N relative offsets + N dynamic tails
  const arrHeads = [];
  let rel = pTails.length * 32;
  for (const t of pTails) {
    arrHeads.push(wordFromBigInt(rel));
    rel += t.length;
  }
  const t3 = concat(wordFromBigInt(pTails.length), ...arrHeads, ...pTails);

  const t0 = encodeDynamicBytes(opB);
  const t1 = encodeDynamicBytes(dSig);
  const t2 = encodeDynamicBytes(rSig);
  const o0 = 128;
  const o1 = o0 + t0.length;
  const o2 = o1 + t1.length;
  const o3 = o2 + t2.length;
  const head = concat(wordFromBigInt(o0), wordFromBigInt(o1), wordFromBigInt(o2), wordFromBigInt(o3));
  const calldata = concat(hexToBytes(VAULT_SELECTORS.rotate, 4), head, t0, t1, t2, t3);
  assertCalldataCeiling('rotate', calldata);
  return bytesToHex(calldata);
}

export function encodeFinalizeRecoveryCall(pendingId) {
  const idBytes = hexToBytes(normalizeBytes32(pendingId), 32);
  const calldata = concat(hexToBytes(VAULT_SELECTORS.finalizeRecovery, 4), idBytes);
  assertCalldataCeiling('finalizeRecovery', calldata);
  return bytesToHex(calldata);
}

export function encodeExpireRecoveryCall(pendingId) {
  const idBytes = hexToBytes(normalizeBytes32(pendingId), 32);
  const calldata = concat(hexToBytes(VAULT_SELECTORS.expireRecovery, 4), idBytes);
  assertCalldataCeiling('expireRecovery', calldata);
  return bytesToHex(calldata);
}

export function encodeCreateVaultCall(initialDailyPk, initialRecoveryPk, salt) {
  const d = hexToBytes(normalizeBytes32(initialDailyPk), 32);
  const r = hexToBytes(normalizeBytes32(initialRecoveryPk), 32);
  const s = hexToBytes(normalizeBytes32(salt), 32);
  return bytesToHex(concat(hexToBytes(FACTORY_SELECTORS.createVault, 4), d, r, s));
}

export function encodePredictVaultCall(initialDailyPk, initialRecoveryPk, salt) {
  const d = hexToBytes(normalizeBytes32(initialDailyPk), 32);
  const r = hexToBytes(normalizeBytes32(initialRecoveryPk), 32);
  const s = hexToBytes(normalizeBytes32(salt), 32);
  return bytesToHex(concat(hexToBytes(FACTORY_SELECTORS.predictVault, 4), d, r, s));
}

/**
 * Encode a validated SignedEnvelope into exact PQVault calldata.
 */
export function encodeEnvelopeCall(envelope) {
  const { decoded, opHex, signatures } = envelope;
  switch (decoded.opKind) {
    case 1:
      return { method: 'pay', calldata: encodePayCall(opHex, signatures[0]) };
    case 2:
      return { method: 'voidOp', calldata: encodeVoidCall(opHex, signatures[0]) };
    case 3:
      return { method: 'rotate', calldata: encodeRotateCall(opHex, signatures[0], signatures[1], signatures.slice(2)) };
    case 4:
      return {
        method: 'startRecovery',
        calldata: encodeStartRecoveryCall(opHex, signatures[0], signatures[1], signatures[2]),
      };
    case 5:
      return { method: 'cancelRecovery', calldata: encodeCancelRecoveryCall(opHex, signatures[0]) };
    default:
      throw new ProtocolError('INVALID_OP_KIND', `Unsupported opKind: ${decoded.opKind}`);
  }
}

function readWordHex(hex, index) {
  const body = String(hex || '').replace(/^0x/i, '');
  const start = index * 64;
  if (body.length < start + 64) {
    throw new ProtocolError('INVALID_ABI_RETURN', `ABI return too short for word ${index}`);
  }
  return body.slice(start, start + 64).toLowerCase();
}

export function decodeVaultState(retHex) {
  const dailyPk = '0x' + readWordHex(retHex, 0);
  const recoveryPk = '0x' + readWordHex(retHex, 1);
  const epoch = BigInt('0x' + readWordHex(retHex, 2));
  const ordinarySeq = BigInt('0x' + readWordHex(retHex, 3));
  const controlSeq = BigInt('0x' + readWordHex(retHex, 4));
  const recoverySeq = BigInt('0x' + readWordHex(retHex, 5));
  const recoveryActive = BigInt('0x' + readWordHex(retHex, 6)) !== 0n;
  return { dailyPk, recoveryPk, epoch, ordinarySeq, controlSeq, recoverySeq, recoveryActive };
}

export function decodePendingRecovery(retHex) {
  const pendingId = '0x' + readWordHex(retHex, 0);
  const pendingDailyPk = '0x' + readWordHex(retHex, 1);
  const pendingRecoveryPk = '0x' + readWordHex(retHex, 2);
  const startSeq = BigInt('0x' + readWordHex(retHex, 3));
  const startTime = BigInt('0x' + readWordHex(retHex, 4));
  const eligibleAt = BigInt('0x' + readWordHex(retHex, 5));
  const expiresAt = BigInt('0x' + readWordHex(retHex, 6));
  const active = BigInt('0x' + readWordHex(retHex, 7)) !== 0n;
  return { pendingId, pendingDailyPk, pendingRecoveryPk, startSeq, startTime, eligibleAt, expiresAt, active };
}

export function decodeAddressReturn(retHex) {
  return '0x' + readWordHex(retHex, 0).slice(24);
}

export function decodeBytes32Return(retHex) {
  return '0x' + readWordHex(retHex, 0);
}

/**
 * Compute EIP-7623 calldata floor gas (21,000 + 10 * zeroBytes + 40 * nonZeroBytes).
 */
export function computeEip7623Floor(calldataInput) {
  const bytes = toBytes(calldataInput);
  let zero = 0n;
  let nonZero = 0n;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) zero += 1n;
    else nonZero += 1n;
  }
  return (
    GAS_BOUNDS.TX_BASE_GAS +
    zero * GAS_BOUNDS.EIP7623_FLOOR_ZERO_BYTE +
    nonZero * GAS_BOUNDS.EIP7623_FLOOR_NONZERO_BYTE
  );
}
