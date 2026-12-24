/**
 * Generates real FIPS 205 SLH-DSA-SHA2-128s signed operations for PQVault Foundry tests.
 * Reads compiled creation bytecode from contracts-pq/out/ to compute exact CREATE2 vault address.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keccak256 } from '../../onchain-ui/keccak.mjs';
import {
  bytesToHex,
  computeOperationId,
  computePendingId,
  encodeOperation,
  encodePossessionMessage,
  hexToBytes,
} from '../codec.mjs';
import { CHANGE_MASK, ETHEREUM_L1_CHAIN_ID, OP_KIND, ROLE } from '../constants.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../manifest.mjs';
import { slhKeygen, slhSignExternal, slhVerifyExternal } from '../test/slh-dsa-ref.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '../..');

function create2Address(deployerHex, saltHex, initCodeBytes) {
  const deployer = hexToBytes(deployerHex, 20);
  const salt = hexToBytes(saltHex, 32);
  const initHash = hexToBytes(keccak256(initCodeBytes), 32);
  const buf = new Uint8Array(1 + 20 + 32 + 32);
  buf[0] = 0xff;
  buf.set(deployer, 1);
  buf.set(salt, 21);
  buf.set(initHash, 53);
  return '0x' + keccak256(buf).slice(26);
}

function pad32Hex(hex) {
  const clean = hex.replace(/^0x/i, '').toLowerCase();
  return clean.padStart(64, '0');
}

function concatBytes(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}

function makeSeed(tag) {
  const s = new Uint8Array(48);
  for (let i = 0; i < 48; i++) s[i] = ((i + 1) * 17 + tag * 31) & 0xff;
  return s;
}

function signAndCheck(msgBytes, keypair) {
  const sig = slhSignExternal(msgBytes, keypair.sk);
  if (!slhVerifyExternal(msgBytes, sig, keypair.pk)) {
    throw new Error('Self-verification failed');
  }
  return bytesToHex(sig);
}

const TEST_DEPLOYER = '0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496';
const ZERO_SALT = '0x' + '00'.repeat(32);

const verifierArtifact = JSON.parse(
  readFileSync(join(ROOT, 'contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json'), 'utf8')
);
const factoryArtifact = JSON.parse(
  readFileSync(join(ROOT, 'contracts-pq/out/PQVaultFactory.sol/PQVaultFactory.json'), 'utf8')
);
const vaultArtifact = JSON.parse(
  readFileSync(join(ROOT, 'contracts-pq/out/PQVault.sol/PQVault.json'), 'utf8')
);

const daily1 = slhKeygen(makeSeed(1));
const recovery1 = slhKeygen(makeSeed(2));
const daily2 = slhKeygen(makeSeed(3));
const recovery2 = slhKeygen(makeSeed(4));

const verifierInit = hexToBytes(verifierArtifact.bytecode.object);
const verifierAddr = create2Address(TEST_DEPLOYER, ZERO_SALT, verifierInit);

const factoryArgs = hexToBytes('0x' + pad32Hex(verifierAddr) + pad32Hex(FIRST_RELEASE_PROFILE_ID));
const factoryInit = concatBytes(hexToBytes(factoryArtifact.bytecode.object), factoryArgs);
const factoryAddr = create2Address(TEST_DEPLOYER, ZERO_SALT, factoryInit);

const vaultArgs = hexToBytes(
  '0x' +
    pad32Hex(verifierAddr) +
    pad32Hex(FIRST_RELEASE_PROFILE_ID) +
    pad32Hex(bytesToHex(daily1.pk)) +
    pad32Hex(bytesToHex(recovery1.pk))
);
const vaultInit = concatBytes(hexToBytes(vaultArtifact.bytecode.object), vaultArgs);
const vaultAddr = create2Address(factoryAddr, ZERO_SALT, vaultInit);

console.log({ verifierAddr, factoryAddr, vaultAddr });

const BASE_TIME = 1_800_000_000n;
const RECIPIENTS = [
  '0x000000000000000000000000000000000000b001',
  '0x000000000000000000000000000000000000b002',
  '0x000000000000000000000000000000000000b003',
  '0x000000000000000000000000000000000000b004',
  '0x000000000000000000000000000000000000b005',
  '0x000000000000000000000000000000000000b006',
  '0x000000000000000000000000000000000000b007',
  '0x000000000000000000000000000000000000b008',
];
const HOSTILE_RECEIVER = '0x000000000000000000000000000000000000bad1';

// 1. Single-leg PAY (epoch 0, seq 0)
const paySingleOp = encodeOperation({
  opKind: OP_KIND.PAY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 900n,
  legs: [{ recipient: RECIPIENTS[0], amount: 1_000_000_000_000_000_000n }],
});
const paySingleSig = signAndCheck(paySingleOp, daily1);

// 2. Max 8-leg batch PAY (epoch 0, seq 0)
const payBatchOp = encodeOperation({
  opKind: OP_KIND.PAY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 3600n,
  legs: RECIPIENTS.map((r, i) => ({ recipient: r, amount: BigInt(i + 1) * 100_000_000_000_000_000n })),
});
const payBatchSig = signAndCheck(payBatchOp, daily1);

// 3. 2-leg PAY where leg 2 is HOSTILE_RECEIVER (tests atomic rollback, reentrancy, gas-burn, return-bomb)
const payHostileOp = encodeOperation({
  opKind: OP_KIND.PAY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 900n,
  legs: [
    { recipient: RECIPIENTS[0], amount: 500_000_000_000_000_000n },
    { recipient: HOSTILE_RECEIVER, amount: 500_000_000_000_000_000n },
  ],
});
const payHostileSig = signAndCheck(payHostileOp, daily1);

// 4. VOID (epoch 0, seq 0)
const voidOp = encodeOperation({
  opKind: OP_KIND.VOID,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 900n,
});
const voidSig = signAndCheck(voidOp, daily1);

// 5. ROTATE both keys (epoch 0, controlSeq 0 -> epoch 1, daily2, recovery2)
const rotateBothOp = encodeOperation({
  opKind: OP_KIND.ROTATE,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  changeMask: CHANGE_MASK.BOTH,
  newDailyPk: bytesToHex(daily2.pk),
  newRecoveryPk: bytesToHex(recovery2.pk),
});
const rotateBothDailySig = signAndCheck(rotateBothOp, daily1);
const rotateBothRecSig = signAndCheck(rotateBothOp, recovery1);
const rotateBothPossDaily = signAndCheck(encodePossessionMessage(ROLE.DAILY, rotateBothOp), daily2);
const rotateBothPossRec = signAndCheck(encodePossessionMessage(ROLE.RECOVERY, rotateBothOp), recovery2);

// 6. START_RECOVERY (epoch 0, recoverySeq 0 -> frozen epoch 1, pending daily2, recovery2)
const startRecOp = encodeOperation({
  opKind: OP_KIND.START_RECOVERY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 0n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  newDailyPk: bytesToHex(daily2.pk),
  newRecoveryPk: bytesToHex(recovery2.pk),
});
const startRecSig = signAndCheck(startRecOp, recovery1);
const startRecPossDaily = signAndCheck(encodePossessionMessage(ROLE.DAILY, startRecOp), daily2);
const startRecPossRec = signAndCheck(encodePossessionMessage(ROLE.RECOVERY, startRecOp), recovery2);
const pendingId = computePendingId(vaultAddr, 1n, 0n, startRecOp);

// 7. CANCEL_RECOVERY (frozen epoch 1, seq = startSeq = 0, matching pendingId)
const cancelRecOp = encodeOperation({
  opKind: OP_KIND.CANCEL_RECOVERY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 1n,
  sequence: 0n,
  validFrom: BASE_TIME,
  validUntil: BASE_TIME + 86400n,
  pendingId,
});
const cancelRecSig = signAndCheck(cancelRecOp, recovery1);
const cancelRecDailySig = signAndCheck(cancelRecOp, daily1);

// 8. PAY after recovery finalized (epoch 2, ordinarySeq 0, valid at BASE_TIME + 48h, signed by daily2)
const FINALIZE_TIME = BASE_TIME + 172_800n;
const payAfterRecOp = encodeOperation({
  opKind: OP_KIND.PAY,
  chainId: ETHEREUM_L1_CHAIN_ID,
  vault: vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  keyEpoch: 2n,
  sequence: 0n,
  validFrom: FINALIZE_TIME,
  validUntil: FINALIZE_TIME + 900n,
  legs: [{ recipient: RECIPIENTS[1], amount: 2_000_000_000_000_000_000n }],
});
const payAfterRecSig = signAndCheck(payAfterRecOp, daily2);

const out = {
  verifierAddr,
  factoryAddr,
  vaultAddr,
  profileId: FIRST_RELEASE_PROFILE_ID,
  baseTime: Number(BASE_TIME),
  finalizeTime: Number(FINALIZE_TIME),
  hostileReceiver: HOSTILE_RECEIVER,
  keys: {
    daily1: bytesToHex(daily1.pk),
    recovery1: bytesToHex(recovery1.pk),
    daily2: bytesToHex(daily2.pk),
    recovery2: bytesToHex(recovery2.pk),
  },
  paySingle: { op: bytesToHex(paySingleOp), opId: computeOperationId(paySingleOp), sig: paySingleSig },
  payBatch: { op: bytesToHex(payBatchOp), opId: computeOperationId(payBatchOp), sig: payBatchSig },
  payHostile: { op: bytesToHex(payHostileOp), opId: computeOperationId(payHostileOp), sig: payHostileSig },
  voidOp: { op: bytesToHex(voidOp), opId: computeOperationId(voidOp), sig: voidSig },
  rotateBoth: {
    op: bytesToHex(rotateBothOp),
    opId: computeOperationId(rotateBothOp),
    dailySig: rotateBothDailySig,
    recoverySig: rotateBothRecSig,
    possDaily: rotateBothPossDaily,
    possRecovery: rotateBothPossRec,
  },
  startRecovery: {
    op: bytesToHex(startRecOp),
    pendingId,
    recoverySig: startRecSig,
    possDaily: startRecPossDaily,
    possRecovery: startRecPossRec,
  },
  cancelRecovery: {
    op: bytesToHex(cancelRecOp),
    opId: computeOperationId(cancelRecOp),
    recoverySig: cancelRecSig,
    dailySig: cancelRecDailySig,
  },
  payAfterRecovery: {
    op: bytesToHex(payAfterRecOp),
    opId: computeOperationId(payAfterRecOp),
    sig: payAfterRecSig,
  },
};

const outPath = join(HERE, 'vault-signed-v1.json');
writeFileSync(outPath, JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${outPath}`);
