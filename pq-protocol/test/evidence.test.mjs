import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  EVIDENCE_STATE,
  ETHEREUM_L1_GENESIS_HASH,
  checkGasBounds,
  evaluateChainEvidence,
  fetchFinalizedCheckpoint,
  inspectVaultAtPinnedBlock,
} from '../evidence.mjs';
import { OP_KIND } from '../constants.mjs';
import { VAULT_SELECTORS } from '../abi.mjs';
import { FIRST_RELEASE_PROFILE_ID, FIRST_RELEASE_VAULT_CODE_HASH } from '../manifest.mjs';
import { keccak256 } from '../../onchain-ui/keccak.mjs';
import { hexToBytes } from '../codec.mjs';

const H1 = '0x' + '11'.repeat(32);
const H2 = '0x' + '22'.repeat(32);
const H3 = '0x' + '33'.repeat(32);
const VAULT = '0x1111111111111111111111111111111111111111';
const VERIFIER = '0x2222222222222222222222222222222222222222';
const PK_D = '0x' + 'aa'.repeat(32);
const PK_R = '0x' + 'bb'.repeat(32);
const MOCK_CODE = '0x60806040';
const MOCK_CODE_HASH = keccak256(hexToBytes(MOCK_CODE));

const word32 = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr32 = (a) => a.replace(/^0x/i, '').toLowerCase().padStart(64, '0');

test('evaluateChainEvidence fails closed without corroboration/exclusiveRpc, expectedCodeHash, or genesisHash', () => {
  const now = 1_800_000_000;
  const latest = { number: '0x100', hash: H1, timestamp: '0x' + (now - 12).toString(16) };
  const finalized = { number: '0xe0', hash: H2 };

  // 1. Single uncorroborated public RPC -> NEVER Verified (Degraded / Needs verification)
  const uncorroborated = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H3,
    expectedCodeHash: H3,
    corroborationFinalized: [],
    exclusiveRpc: false,
    nowSec: now,
  });
  assert.equal(uncorroborated.state, EVIDENCE_STATE.DEGRADED);
  assert.match(uncorroborated.reasons.join(' '), /uncorroborated/i);

  // 2. Blank expectedCodeHash -> NEVER Verified
  const noCodeHash = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H3,
    expectedCodeHash: null,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(noCodeHash.state, EVIDENCE_STATE.DEGRADED);
  assert.match(noCodeHash.reasons.join(' '), /expectedCodeHash/i);

  // 3. Missing genesisHash -> NEVER Verified
  const noGenesis = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: null,
    codeHash: H3,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(noGenesis.state, EVIDENCE_STATE.DEGRADED);
  assert.match(noGenesis.reasons.join(' '), /genesis/i);

  // 4. Wrong genesisHash -> Disputed
  const badGenesis = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: H1,
    codeHash: H3,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(badGenesis.state, EVIDENCE_STATE.DISPUTED);
  assert.match(badGenesis.reasons.join(' '), /genesis/i);

  // 5. Verified pass via 2+ independent corroborating RPCs + genesis + expectedCodeHash
  const okCorrob = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H3,
    expectedCodeHash: H3,
    stateHash: H1,
    corroborationFinalized: [{ number: '0xe0', hash: H2, genesisHash: ETHEREUM_L1_GENESIS_HASH, stateHash: H1 }],
    nowSec: now,
  });
  assert.equal(okCorrob.state, EVIDENCE_STATE.VERIFIED);
  assert.equal(okCorrob.codeVerified, true);
  assert.equal(okCorrob.corroborated, true);
  assert.equal(okCorrob.genesisVerified, true);

  // 6. Verified pass via exclusiveRpc + genesis + expectedCodeHash
  const okExclusive = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H3,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(okExclusive.state, EVIDENCE_STATE.VERIFIED);
  assert.equal(okExclusive.exclusiveRpc, true);

  // 7. Corroborating RPC disagrees on vault state -> Disputed
  const badState = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H3,
    expectedCodeHash: H3,
    stateHash: H1,
    corroborationFinalized: [{ number: '0xe0', hash: H2, genesisHash: ETHEREUM_L1_GENESIS_HASH, stateHash: H3 }],
    nowSec: now,
  });
  assert.equal(badState.state, EVIDENCE_STATE.DISPUTED);
  assert.match(badState.reasons.join(' '), /PQVault state/i);

  // Stale latest block (>120s) -> Degraded
  const stale = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: { number: '0x100', hash: H1, timestamp: '0x' + (now - 300).toString(16) },
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(stale.state, EVIDENCE_STATE.DEGRADED);
  assert.match(stale.reasons.join(' '), /stale/i);

  // Missing finalized checkpoint -> Degraded
  const noFin = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: null,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(noFin.state, EVIDENCE_STATE.DEGRADED);

  // Conflicting finalized hash at same height -> Disputed
  const conflict = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: H3,
    corroborationFinalized: [{ number: '0xe0', hash: H3, genesisHash: ETHEREUM_L1_GENESIS_HASH }],
    nowSec: now,
  });
  assert.equal(conflict.state, EVIDENCE_STATE.DISPUTED);
  assert.match(conflict.reasons.join(' '), /disagrees/i);

  // Code hash mismatch -> Disputed
  const badCode = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    codeHash: H1,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(badCode.state, EVIDENCE_STATE.DISPUTED);
  assert.equal(badCode.codeVerified, false);

  // Wrong chain -> Disputed
  const baseChain = evaluateChainEvidence({
    chainId: '0x2105',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    nowSec: now,
  });
  assert.equal(baseChain.state, EVIDENCE_STATE.DISPUTED);

  // Reconciling state when recovering from dispute without active contradiction
  const rec = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: H3,
    exclusiveRpc: true,
    reconciling: true,
    nowSec: now,
  });
  assert.equal(rec.state, EVIDENCE_STATE.RECONCILING);

  // Corroboration at a different height does not falsely count as hash-corroborated
  const diffHeight = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: H3,
    corroborationFinalized: [{ number: '0xdf', hash: H3, genesisHash: ETHEREUM_L1_GENESIS_HASH }],
    nowSec: now,
  });
  assert.equal(diffHeight.corroborated, false);
  assert.equal(diffHeight.state, EVIDENCE_STATE.DEGRADED);
});

test('inspectVaultAtPinnedBlock decodes PQVault state pinned to one block hash and enforces fail-closed corroboration', async () => {
  const now = 1_800_000_000;
  const tags = [];
  const makeMockRpc = () => async (method, params) => {
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_getBlockByNumber' && params[0] === '0x0') {
      return { number: '0x0', hash: ETHEREUM_L1_GENESIS_HASH };
    }
    if (method === 'eth_getBlockByNumber' && params[0] === 'latest') {
      return { number: '0x100', hash: H1, timestamp: '0x' + (now - 6).toString(16) };
    }
    if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
      return { number: '0xe0', hash: H2 };
    }
    if (method === 'eth_getCode') {
      tags.push(params[1]);
      return MOCK_CODE;
    }
    if (method === 'eth_getBalance') {
      tags.push(params[1]);
      return '0x' + (2n * 10n ** 18n).toString(16);
    }
    if (method === 'eth_call') {
      if (params[1]?.blockHash === H1) tags.push(params[1]);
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

  const rpcCall = makeMockRpc();

  // Single uncorroborated public RPC -> Degraded (never Verified)
  const uncorrob = await inspectVaultAtPinnedBlock(rpcCall, VAULT, {
    nowSec: now,
    expectedCodeHash: MOCK_CODE_HASH,
    exclusiveRpc: false,
  });
  assert.equal(uncorrob.evidence.state, EVIDENCE_STATE.DEGRADED);

  // Exclusive RPC with default FIRST_RELEASE_VAULT_CODE_HASH mismatch against mock bytecode -> Disputed
  const mismatchedDefault = await inspectVaultAtPinnedBlock(rpcCall, VAULT, {
    nowSec: now,
    exclusiveRpc: true,
  });
  assert.equal(mismatchedDefault.evidence.state, EVIDENCE_STATE.DISPUTED);
  assert.equal(mismatchedDefault.evidence.codeVerified, false);

  // Multi-RPC corroboration + matching expectedCodeHash -> Verified
  tags.length = 0;
  const res = await inspectVaultAtPinnedBlock(rpcCall, VAULT, {
    nowSec: now,
    expectedCodeHash: MOCK_CODE_HASH,
    corroborationRpcCalls: [makeMockRpc()],
  });
  assert.equal(res.deployed, true);
  assert.equal(res.balanceWei, 2n * 10n ** 18n);
  assert.equal(res.verifier, VERIFIER);
  assert.equal(res.profileId, FIRST_RELEASE_PROFILE_ID);
  assert.equal(res.state.epoch, 3n);
  assert.equal(res.state.ordinarySeq, 7n);
  assert.equal(res.state.controlSeq, 1n);
  assert.equal(res.state.recoveryActive, false);
  assert.equal(res.evidence.state, EVIDENCE_STATE.VERIFIED);
  assert.equal(res.evidence.corroborated, true);
  assert.ok(tags.length >= 6 && tags.every((t) => t.blockHash === H1 && t.requireCanonical === true));
});

test('checkGasBounds enforces ordinary and heavy ceilings', () => {
  const ok = checkGasBounds(OP_KIND.PAY, '0x' + 'ab'.repeat(200), 1_500_000n);
  assert.equal(ok.withinBounds, true);
  const tooHigh = checkGasBounds(OP_KIND.PAY, '0x' + 'ab'.repeat(200), 6_000_000n);
  assert.equal(tooHigh.withinBounds, false);
  const rotOk = checkGasBounds(OP_KIND.ROTATE, '0x' + 'ab'.repeat(200), 6_000_000n);
  assert.equal(rotOk.withinBounds, true);
});

test('consensusCheckpoint hook verifies matching blockHash/stateRoot and escalates mismatches to Disputed', async () => {
  const now = 1_800_000_000;
  const SR1 = '0x' + '44'.repeat(32);
  const SR2 = '0x' + '55'.repeat(32);
  const latest = { number: '0x100', hash: H1, stateRoot: SR1, timestamp: '0x' + (now - 10).toString(16) };
  const finalized = { number: '0xe0', hash: H2, stateRoot: SR2 };

  // Matching finalized blockHash + stateRoot + genesis + pinned codeHash -> Verified + checkpointVerified
  const ok = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: FIRST_RELEASE_VAULT_CODE_HASH,
    consensusCheckpoint: { blockNumber: '0xe0', blockHash: H2, stateRoot: SR2 },
    nowSec: now,
  });
  assert.equal(ok.state, EVIDENCE_STATE.VERIFIED);
  assert.equal(ok.checkpointVerified, true);

  // Mismatched blockHash -> Disputed
  const badHash = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: FIRST_RELEASE_VAULT_CODE_HASH,
    consensusCheckpoint: { blockNumber: 0xe0, blockHash: H3 },
    nowSec: now,
  });
  assert.equal(badHash.state, EVIDENCE_STATE.DISPUTED);
  assert.equal(badHash.checkpointVerified, false);
  assert.match(badHash.reasons.join(' '), /blockHash mismatch/i);

  // Mismatched stateRoot -> Disputed
  const badRoot = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: FIRST_RELEASE_VAULT_CODE_HASH,
    consensusCheckpoint: { blockNumber: 0xe0, blockHash: H2, stateRoot: H3 },
    nowSec: now,
  });
  assert.equal(badRoot.state, EVIDENCE_STATE.DISPUTED);
  assert.equal(badRoot.checkpointVerified, false);
  assert.match(badRoot.reasons.join(' '), /stateRoot mismatch/i);

  // Missing header at checkpoint height -> Degraded
  const missing = evaluateChainEvidence({
    chainId: '0x1',
    latestBlock: latest,
    finalizedBlock: finalized,
    genesisHash: ETHEREUM_L1_GENESIS_HASH,
    expectedCodeHash: FIRST_RELEASE_VAULT_CODE_HASH,
    consensusCheckpoint: { blockNumber: 0xd0, blockHash: H3 },
    nowSec: now,
  });
  assert.equal(missing.state, EVIDENCE_STATE.DEGRADED);
  assert.equal(missing.checkpointVerified, false);

  // inspectVaultAtPinnedBlock auto-fetches historical checkpoint block when height differs from latest/finalized
  const rpcCall = async (method, params) => {
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_getBlockByNumber' && params[0] === '0x0') {
      return { number: '0x0', hash: ETHEREUM_L1_GENESIS_HASH };
    }
    if (method === 'eth_getBlockByNumber' && params[0] === 'latest') return latest;
    if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') return finalized;
    if (method === 'eth_getBlockByNumber' && params[0] === '0xd0') {
      return { number: '0xd0', hash: H3, stateRoot: SR2 };
    }
    if (method === 'eth_getCode') return '0x';
    if (method === 'eth_getBalance') return '0x0';
    throw new Error('unexpected ' + method);
  };
  const fetchedOk = await inspectVaultAtPinnedBlock(rpcCall, VAULT, {
    nowSec: now,
    consensusCheckpoint: { blockNumber: 0xd0, blockHash: H3, stateRoot: SR2 },
  });
  assert.equal(fetchedOk.evidence.state, EVIDENCE_STATE.VERIFIED);
  assert.equal(fetchedOk.evidence.checkpointVerified, true);

  const fetchedDisputed = await inspectVaultAtPinnedBlock(rpcCall, VAULT, {
    nowSec: now,
    consensusCheckpoint: { blockNumber: 0xd0, blockHash: H1 },
  });
  assert.equal(fetchedDisputed.evidence.state, EVIDENCE_STATE.DISPUTED);
  assert.equal(fetchedDisputed.evidence.checkpointVerified, false);
});

test('fetchFinalizedCheckpoint queries Beacon REST API, verifies matches, disputes mismatches, and fails closed on errors', async () => {
  const now = 1_800_000_000;
  const SR1 = '0x' + '44'.repeat(32);
  const SR2 = '0x' + '55'.repeat(32);

  let mode = 'valid';
  const srv = http.createServer((req, res) => {
    if (req.url !== '/eth/v2/beacon/blocks/finalized') {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    if (mode === 'valid') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          data: {
            message: {
              body: {
                execution_payload: {
                  block_number: '224',
                  block_hash: '0x' + H2.slice(2).toUpperCase(),
                  state_root: SR2,
                },
              },
            },
          },
        })
      );
      return;
    }
    if (mode === 'mismatch') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          data: {
            message: {
              body: {
                execution_payload: {
                  block_number: '224',
                  block_hash: H3,
                  state_root: SR2,
                },
              },
            },
          },
        })
      );
      return;
    }
    if (mode === 'malformed') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: { message: { body: { execution_payload: { block_number: '224' } } } } }));
      return;
    }
    if (mode === 'bad_json') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('not-json');
      return;
    }
    res.writeHead(503);
    res.end('service unavailable');
  });

  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const beaconUrl = `http://127.0.0.1:${port}/`;

  try {
    // 1. Valid finalized block
    const cp = await fetchFinalizedCheckpoint(beaconUrl);
    assert.deepEqual(cp, { blockNumber: 224, blockHash: H2, stateRoot: SR2 });

    const latest = { number: '0x100', hash: H1, stateRoot: SR1, timestamp: '0x' + (now - 10).toString(16) };
    const finalized = { number: '0xe0', hash: H2, stateRoot: SR2 };
    const rpcCall = async (method, params) => {
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_getBlockByNumber' && params[0] === '0x0') {
        return { number: '0x0', hash: ETHEREUM_L1_GENESIS_HASH };
      }
      if (method === 'eth_getBlockByNumber' && params[0] === 'latest') return latest;
      if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') return finalized;
      if (method === 'eth_getCode') return '0x';
      if (method === 'eth_getBalance') return '0x0';
      throw new Error('unexpected ' + method);
    };

    const verified = await inspectVaultAtPinnedBlock(rpcCall, VAULT, { nowSec: now, beaconUrl });
    assert.equal(verified.evidence.state, EVIDENCE_STATE.VERIFIED);
    assert.equal(verified.evidence.checkpointVerified, true);

    // 2. Mismatched blockHash from Beacon -> Disputed
    mode = 'mismatch';
    const disputed = await inspectVaultAtPinnedBlock(rpcCall, VAULT, { nowSec: now, beaconUrl });
    assert.equal(disputed.evidence.state, EVIDENCE_STATE.DISPUTED);
    assert.equal(disputed.evidence.checkpointVerified, false);
    assert.match(disputed.evidence.reasons.join(' '), /blockHash mismatch/i);

    // 3. Malformed payload -> fail closed
    mode = 'malformed';
    await assert.rejects(() => fetchFinalizedCheckpoint(beaconUrl), /block_hash/i);

    // 4. Invalid JSON -> fail closed
    mode = 'bad_json';
    await assert.rejects(() => fetchFinalizedCheckpoint(beaconUrl), /invalid JSON/i);

    // 5. HTTP 503 -> fail closed
    mode = 'error';
    await assert.rejects(() => fetchFinalizedCheckpoint(beaconUrl), /HTTP 503/);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }

  // 6. Unreachable Beacon server -> fail closed
  await assert.rejects(() => fetchFinalizedCheckpoint(`http://127.0.0.1:${port}`, { timeoutMs: 1000 }), /failed/i);
  await assert.rejects(() => fetchFinalizedCheckpoint('ftp://127.0.0.1:5052'), /http:\/\/ or https:\/\//i);
});
