import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EVIDENCE_STATE,
  ETHEREUM_L1_GENESIS_HASH,
  checkGasBounds,
  evaluateChainEvidence,
  inspectVaultAtPinnedBlock,
} from '../evidence.mjs';
import { OP_KIND } from '../constants.mjs';
import { VAULT_SELECTORS } from '../abi.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../manifest.mjs';

const H1 = '0x' + '11'.repeat(32);
const H2 = '0x' + '22'.repeat(32);
const H3 = '0x' + '33'.repeat(32);
const VAULT = '0x1111111111111111111111111111111111111111';
const VERIFIER = '0x2222222222222222222222222222222222222222';
const PK_D = '0x' + 'aa'.repeat(32);
const PK_R = '0x' + 'bb'.repeat(32);

const word32 = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr32 = (a) => a.replace(/^0x/i, '').toLowerCase().padStart(64, '0');

test('evaluateChainEvidence classifies Verified, Degraded, Disputed, and Reconciling', () => {
  const now = 1_800_000_000;
  const latest = { number: '0x100', hash: H1, timestamp: '0x' + (now - 12).toString(16) };
  const finalized = { number: '0xe0', hash: H2 };

  const ok = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H3,
    expectedCodeHash: H3,
    corroborationFinalized: [{ number: '0xe0', hash: H2 }],
    nowSec: now,
  });
  assert.equal(ok.state, EVIDENCE_STATE.VERIFIED);
  assert.equal(ok.codeVerified, true);
  assert.equal(ok.corroborated, true);

  // Stale latest block (>120s) -> Degraded
  const stale = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: { number: '0x100', hash: H1, timestamp: '0x' + (now - 300).toString(16) },
    finalizedBlock: finalized,
    nowSec: now,
  });
  assert.equal(stale.state, EVIDENCE_STATE.DEGRADED);
  assert.match(stale.reasons.join(' '), /stale/i);

  // Missing finalized checkpoint -> Degraded
  const noFin = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: null,
    nowSec: now,
  });
  assert.equal(noFin.state, EVIDENCE_STATE.DEGRADED);

  // Conflicting finalized hash at same height -> Disputed
  const conflict = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    corroborationFinalized: [{ number: '0xe0', hash: H3 }],
    nowSec: now,
  });
  assert.equal(conflict.state, EVIDENCE_STATE.DISPUTED);
  assert.match(conflict.reasons.join(' '), /disagrees/i);

  // Code hash mismatch -> Disputed
  const badCode = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    codeHash: H1,
    expectedCodeHash: H3,
    nowSec: now,
  });
  assert.equal(badCode.state, EVIDENCE_STATE.DISPUTED);
  assert.equal(badCode.codeVerified, false);

  // Wrong chain -> Disputed
  const baseChain = evaluateChainEvidence({
    chainId: '0x2105',
    latestBlock: latest,
    finalizedBlock: finalized,
    nowSec: now,
  });
  assert.equal(baseChain.state, EVIDENCE_STATE.DISPUTED);

  // Reconciling state when recovering from dispute without active contradiction
  const rec = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    reconciling: true,
    nowSec: now,
  });
  assert.equal(rec.state, EVIDENCE_STATE.RECONCILING);

  // Corroboration at a different height does not falsely count as hash-corroborated
  const diffHeight = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    corroborationFinalized: [{ number: '0xdf', hash: H3 }],
    nowSec: now,
  });
  assert.equal(diffHeight.corroborated, false);
});

test('inspectVaultAtPinnedBlock decodes PQVault state pinned to one block hash', async () => {
  const now = 1_800_000_000;
  const tags = [];
  const rpcCall = async (method, params) => {
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_getBlockByNumber' && params[0] === 'latest') {
      return { number: '0x100', hash: H1, timestamp: '0x' + (now - 6).toString(16) };
    }
    if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
      return { number: '0xe0', hash: H2 };
    }
    if (method === 'eth_getCode') {
      tags.push(params[1]);
      return '0x60806040';
    }
    if (method === 'eth_getBalance') {
      tags.push(params[1]);
      return '0x' + (2n * 10n ** 18n).toString(16);
    }
    if (method === 'eth_call') {
      tags.push(params[1]);
      const sel = params[0].data.slice(0, 10);
      if (sel === VAULT_SELECTORS.vaultState) {
        return (
          '0x' +
          PK_D.slice(2) +
          PK_R.slice(2) +
          word32(3) +
          word32(7) +
          word32(1) +
          word32(0) +
          word32(0)
        );
      }
      if (sel === VAULT_SELECTORS.pendingRecovery) {
        return '0x' + word32(0).repeat(8);
      }
      if (sel === VAULT_SELECTORS.verifier) return '0x' + addr32(VERIFIER);
      if (sel === VAULT_SELECTORS.profileId) return FIRST_RELEASE_PROFILE_ID;
    }
    throw new Error('unexpected ' + method);
  };

  const res = await inspectVaultAtPinnedBlock(rpcCall, VAULT, { nowSec: now });
  assert.equal(res.deployed, true);
  assert.equal(res.balanceWei, 2n * 10n ** 18n);
  assert.equal(res.verifier, VERIFIER);
  assert.equal(res.profileId, FIRST_RELEASE_PROFILE_ID);
  assert.equal(res.state.epoch, 3n);
  assert.equal(res.state.ordinarySeq, 7n);
  assert.equal(res.state.controlSeq, 1n);
  assert.equal(res.state.recoveryActive, false);
  assert.equal(res.evidence.state, EVIDENCE_STATE.VERIFIED);
  assert.ok(tags.length >= 6 && tags.every((t) => t === H1));
});

test('checkGasBounds enforces ordinary and heavy ceilings', () => {
  const ok = checkGasBounds(OP_KIND.PAY, '0x' + 'ab'.repeat(200), 1_500_000n);
  assert.equal(ok.withinBounds, true);
  const tooHigh = checkGasBounds(OP_KIND.PAY, '0x' + 'ab'.repeat(200), 6_000_000n);
  assert.equal(tooHigh.withinBounds, false);
  const rotOk = checkGasBounds(OP_KIND.ROTATE, '0x' + 'ab'.repeat(200), 6_000_000n);
  assert.equal(rotOk.withinBounds, true);
});
