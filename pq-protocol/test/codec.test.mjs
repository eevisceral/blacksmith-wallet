import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ABI_CALLDATA_CEILINGS,
  ETHEREUM_L1_CHAIN_ID,
  GAS_BOUNDS,
  OP_KIND,
  PROTOCOL_VERSION,
  ROLE,
  SIZES,
  TIMING,
  TRANSPORT_LIMITS,
} from '../constants.mjs';
import {
  ProtocolError,
  bytesToHex,
  computeOperationId,
  computePendingId,
  decodeOperation,
  decodePossessionMessage,
  decodeSetupChallenge,
  encodeOperation,
  encodePossessionMessage,
  encodeSetupChallenge,
  expectedSignatureCount,
  hexToBytes,
} from '../codec.mjs';
import {
  FIRST_RELEASE_PROFILE_ID,
  FIRST_RELEASE_PROFILE_SPEC,
  deriveProfileId,
  validateDeploymentManifest,
} from '../manifest.mjs';
import {
  VAULT_SELECTORS,
  computeEip7623Floor,
  encodeCancelRecoveryCall,
  encodeExpireRecoveryCall,
  encodeFinalizeRecoveryCall,
  encodePayCall,
  encodeRotateCall,
  encodeStartRecoveryCall,
  encodeVoidCall,
} from '../abi.mjs';
import {
  createWalletError,
  validateAccountDescriptor,
  validateSignedEnvelope,
  validateUnsignedIntent,
} from '../journal.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const VECTORS = JSON.parse(readFileSync(join(HERE, '../vectors/canonical-v1.json'), 'utf8'));

test('W02 profileId derivation is deterministic and matches golden vectors', () => {
  assert.equal(deriveProfileId(FIRST_RELEASE_PROFILE_SPEC), FIRST_RELEASE_PROFILE_ID);
  assert.equal(VECTORS.profileId, FIRST_RELEASE_PROFILE_ID);
  assert.equal(TIMING.RECOVERY_DELAY_SEC, 48 * 3600);
  assert.equal(TIMING.RECOVERY_FINALIZE_WINDOW_SEC, 7 * 86400);
});

test('W02 positive canonical operations round-trip byte-for-byte against golden vectors', () => {
  for (const [name, vec] of Object.entries(VECTORS.operations)) {
    const decoded = decodeOperation(vec.hex);
    const reEncoded = bytesToHex(encodeOperation(decoded));
    assert.equal(reEncoded, vec.hex, `${name} round-trip mismatch`);
    assert.equal(hexToBytes(reEncoded).length, vec.byteLength, `${name} length mismatch`);
    assert.equal(computeOperationId(reEncoded), vec.operationId, `${name} operationId mismatch`);
  }
  assert.equal(VECTORS.operations.paySingle.byteLength, SIZES.MIN_PAY_LEN);
  assert.equal(VECTORS.operations.payMaxBatch.byteLength, SIZES.MAX_PAY_LEN);
  assert.equal(VECTORS.operations.voidOp.byteLength, SIZES.VOID_LEN);
  assert.equal(VECTORS.operations.rotateBoth.byteLength, SIZES.ROTATE_LEN);
  assert.equal(VECTORS.operations.startRecovery.byteLength, SIZES.START_RECOVERY_LEN);
  assert.equal(VECTORS.operations.cancelRecovery.byteLength, SIZES.CANCEL_RECOVERY_LEN);
});

test('W02 possession proofs (BKVPK001) and setup challenges (BKVSE001) round-trip and reject misuse', () => {
  for (const [name, vec] of Object.entries(VECTORS.possession)) {
    const decoded = decodePossessionMessage(vec.hex);
    assert.equal(decoded.role, vec.role, `${name} role mismatch`);
    const reEncoded = bytesToHex(encodePossessionMessage(decoded.role, decoded.opBytes));
    assert.equal(reEncoded, vec.hex, `${name} possession round-trip mismatch`);
    assert.throws(() => decodeOperation(vec.hex), ProtocolError);
  }
  assert.equal(VECTORS.possession.rotateDaily.byteLength, SIZES.POSSESSION_ROTATE_LEN);
  assert.equal(VECTORS.possession.startDaily.byteLength, SIZES.POSSESSION_START_RECOVERY_LEN);

  // Setup challenge round-trip & isolation from onchain op decoder
  const setup = decodeSetupChallenge(VECTORS.setup.daily.hex);
  assert.equal(setup.role, ROLE.DAILY);
  assert.equal(bytesToHex(encodeSetupChallenge(setup)), VECTORS.setup.daily.hex);
  assert.throws(() => decodeOperation(VECTORS.setup.daily.hex), ProtocolError);
  assert.throws(() => decodePossessionMessage(VECTORS.setup.daily.hex), ProtocolError);

  // Possession proof rejects PAY / VOID / CANCEL_RECOVERY
  assert.throws(() => encodePossessionMessage(ROLE.DAILY, VECTORS.operations.paySingle.hex), {
    code: 'INVALID_POSSESSION_OP',
  });
  assert.throws(() => encodePossessionMessage(3, VECTORS.operations.rotateBoth.hex), {
    code: 'INVALID_ROLE',
  });
});

test('W02 negative canonical vectors all fail deterministically with expected error codes', () => {
  assert.ok(VECTORS.negativeOperations.length >= 18);
  for (const neg of VECTORS.negativeOperations) {
    assert.throws(
      () => decodeOperation(neg.hex),
      (err) => {
        assert.ok(err instanceof ProtocolError, `${neg.name}: expected ProtocolError`);
        assert.equal(err.code, neg.expectedError, `${neg.name}: got ${err.code}, expected ${neg.expectedError}`);
        return true;
      },
      `${neg.name} should fail`
    );
  }
});

test('W02 pendingId computation and expectedSignatureCount match protocol rules', () => {
  const start = VECTORS.operations.startRecovery;
  const pid = computePendingId(start.fields.vault, 1n, 0n, start.hex);
  assert.equal(pid, VECTORS.derived.startRecoveryPendingId);

  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.paySingle.hex)), 1);
  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.voidOp.hex)), 1);
  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.cancelRecovery.hex)), 1);
  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.rotateDaily.hex)), 3);
  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.rotateRecovery.hex)), 3);
  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.rotateBoth.hex)), 4);
  assert.equal(expectedSignatureCount(decodeOperation(VECTORS.operations.startRecovery.hex)), 3);
});

test('W02 ABI calldata encoding stays within exact per-selector ceilings and EIP-7623 floors', () => {
  const dummySig = new Uint8Array(SIZES.SIG_LEN).fill(0xab);

  const payCall = encodePayCall(VECTORS.operations.payMaxBatch.hex, dummySig);
  assert.equal(hexToBytes(payCall).length, ABI_CALLDATA_CEILINGS.pay);
  assert.ok(payCall.startsWith(VAULT_SELECTORS.pay));

  const voidCall = encodeVoidCall(VECTORS.operations.voidOp.hex, dummySig);
  assert.equal(hexToBytes(voidCall).length, ABI_CALLDATA_CEILINGS.voidOp);

  const cancelCall = encodeCancelRecoveryCall(VECTORS.operations.cancelRecovery.hex, dummySig);
  assert.equal(hexToBytes(cancelCall).length, ABI_CALLDATA_CEILINGS.cancelRecovery);

  const startCall = encodeStartRecoveryCall(VECTORS.operations.startRecovery.hex, dummySig, dummySig, dummySig);
  assert.equal(hexToBytes(startCall).length, ABI_CALLDATA_CEILINGS.startRecovery);

  const rotCall = encodeRotateCall(VECTORS.operations.rotateBoth.hex, dummySig, dummySig, [dummySig, dummySig]);
  assert.equal(hexToBytes(rotCall).length, ABI_CALLDATA_CEILINGS.rotate);

  const finCall = encodeFinalizeRecoveryCall(VECTORS.derived.startRecoveryPendingId);
  assert.equal(hexToBytes(finCall).length, ABI_CALLDATA_CEILINGS.finalizeRecovery);

  const expCall = encodeExpireRecoveryCall(VECTORS.derived.startRecoveryPendingId);
  assert.equal(hexToBytes(expCall).length, ABI_CALLDATA_CEILINGS.expireRecovery);

  // EIP-7623 floor sanity checks: 4-sig rotate floor ~1.29M gas, well below 10M budget
  const rotFloor = computeEip7623Floor(rotCall);
  assert.ok(rotFloor > 1_250_000n && rotFloor < 1_350_000n, `unexpected rotate floor ${rotFloor}`);
  assert.ok(rotFloor < GAS_BOUNDS.BUDGET_HEAVY_GAS);
});

test('W02 transport schemas & deployment manifest validator enforce strict bounds', () => {
  const dummySigHex = '0x' + 'cd'.repeat(SIZES.SIG_LEN);
  const intent = validateUnsignedIntent({
    version: PROTOCOL_VERSION,
    opHex: VECTORS.operations.paySingle.hex,
    operationId: VECTORS.operations.paySingle.operationId,
    createdAt: 1_800_000_000,
  });
  assert.equal(intent.decoded.opKind, OP_KIND.PAY);

  const env = validateSignedEnvelope({
    version: PROTOCOL_VERSION,
    opHex: VECTORS.operations.paySingle.hex,
    operationId: VECTORS.operations.paySingle.operationId,
    signatures: [dummySigHex],
  });
  assert.equal(env.signatures.length, 1);

  assert.throws(
    () =>
      validateSignedEnvelope({
        version: PROTOCOL_VERSION,
        opHex: VECTORS.operations.paySingle.hex,
        operationId: intent.operationId,
        signatures: [dummySigHex, dummySigHex],
      }),
    { code: 'INVALID_SIG_COUNT' }
  );

  const desc = validateAccountDescriptor({
    version: PROTOCOL_VERSION,
    chainId: Number(ETHEREUM_L1_CHAIN_ID),
    vault: '0x1111111111111111111111111111111111111111',
    factory: '0x2222222222222222222222222222222222222222',
    verifier: '0x3333333333333333333333333333333333333333',
    profileId: FIRST_RELEASE_PROFILE_ID,
    manifestDigest: '0x' + 'aa'.repeat(32),
    expectedCodeHash: '0x' + 'bb'.repeat(32),
    salt: '0x' + 'cc'.repeat(32),
  });
  assert.equal(desc.chainId, 1);

  const payment = { version: PROTOCOL_VERSION, opHex: intent.opHex };
  assert.throws(() => validateSignedEnvelope({ ...payment, signatures: [dummySigHex] }), { code: 'INVALID_SCHEMA' });
  for (const [validate, payload, cap] of [
    [validateUnsignedIntent, payment, TRANSPORT_LIMITS.UNSIGNED_INTENT_MAX_BYTES],
    [validateSignedEnvelope, { ...payment, operationId: intent.operationId, signatures: [dummySigHex] }, TRANSPORT_LIMITS.SIGNED_ENVELOPE_MAX_BYTES],
    [validateAccountDescriptor, desc, TRANSPORT_LIMITS.ACCOUNT_DESCRIPTOR_MAX_BYTES],
  ]) {
    const value = { ...payload, note: '€' };
    value.note += 'x'.repeat(cap - Buffer.byteLength(JSON.stringify(value)));
    assert.doesNotThrow(() => validate(value));
    value.note += 'x';
    assert.throws(() => validate(value), { code: 'PAYLOAD_TOO_LARGE' });
  }

  const manifest = validateDeploymentManifest({
    chainId: 1,
    profileId: FIRST_RELEASE_PROFILE_ID,
    verifierAddress: '0x3333333333333333333333333333333333333333',
    factoryAddress: '0x2222222222222222222222222222222222222222',
    verifierCodeHash: '0x' + '11'.repeat(32),
    factoryCodeHash: '0x' + '22'.repeat(32),
    vaultRuntimeCodeHash: '0x' + '33'.repeat(32),
    abiHash: '0x' + '44'.repeat(32),
    releaseVersion: '0.1.0-rc1',
    sourceCommit: 'e3a499b6c74f266cff0cac0aaffa2894e5289c85',
  });
  assert.equal(manifest.profileId, FIRST_RELEASE_PROFILE_ID);

  const err = createWalletError({
    code: 'CHAIN_DISPUTED',
    category: 'blocked',
    message: 'Conflicting finalized headers observed.',
  });
  assert.equal(err.fundsChanged, false);
  assert.equal(err.authorityChanged, false);
});
