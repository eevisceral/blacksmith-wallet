/**
 * Ethereum L1 Chain Evidence & Block-Pinned Vault Reader (W05).
 * Deterministic Verified / Degraded / Disputed / Reconciling state machine.
 * Shared by onchain-ui/ and mcp/ with zero external dependencies.
 */

import { keccak256 } from '../onchain-ui/keccak.mjs';
import { ETHEREUM_L1_CHAIN_ID, GAS_BOUNDS, OP_KIND, TIMING, ZERO_BYTES32 } from './constants.mjs';
import {
  VAULT_SELECTORS,
  computeEip7623Floor,
  decodeAddressReturn,
  decodeBytes32Return,
  decodePendingRecovery,
  decodeVaultState,
} from './abi.mjs';
import { computeKeyFingerprint, hexToBytes, normalizeAddress, normalizeBytes32 } from './codec.mjs';
import { FIRST_RELEASE_PROFILE_ID, FIRST_RELEASE_VAULT_CODE_HASH } from './manifest.mjs';

export const ETHEREUM_L1_GENESIS_HASH =
  '0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3';

export const EVIDENCE_STATE = Object.freeze({
  VERIFIED: 'Verified',
  DEGRADED: 'Degraded',
  DISPUTED: 'Disputed',
  RECONCILING: 'Reconciling',
});

function parseHexNum(v) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number' && Number.isFinite(v)) return BigInt(Math.floor(v));
  if (typeof v === 'string' && /^0x[0-9a-fA-F]+$/.test(v)) return BigInt(v);
  return null;
}

function normHash(h) {
  return typeof h === 'string' && /^0x[0-9a-fA-F]{64}$/.test(h) ? h.toLowerCase() : null;
}

function parseBlockNumberField(v) {
  let bn = null;
  if (typeof v === 'string') {
    if (/^\d+$/.test(v)) bn = BigInt(v);
    else if (/^0x[0-9a-fA-F]+$/.test(v)) bn = BigInt(v);
  } else if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) {
    bn = BigInt(v);
  } else if (typeof v === 'bigint' && v >= 0n) {
    bn = v;
  }
  if (bn === null || bn > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(bn);
}

/**
 * Fetch the finalized execution-layer checkpoint from a Beacon Node REST API
 * (`GET <beaconUrl>/eth/v2/beacon/blocks/finalized`). Fails closed on any HTTP,
 * timeout, JSON, or schema error.
 */
export async function fetchFinalizedCheckpoint(beaconUrl, { fetchImpl = globalThis.fetch, timeoutMs = 8000 } = {}) {
  const raw = String(beaconUrl || '').trim();
  if (!raw) throw new Error('Beacon API URL is required.');
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('Invalid Beacon API URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Beacon API URL must use http:// or https://.');
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('Fetch implementation unavailable for Beacon API request.');
  }

  const base = raw.replace(/\/+$/, '');
  const endpoint = `${base}/eth/v2/beacon/blocks/finalized`;
  const ac = new AbortController();
  const ms = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 8000;
  const timer = setTimeout(() => ac.abort(), ms);

  let json;
  try {
    let res;
    try {
      res = await fetchImpl(endpoint, {
        headers: { accept: 'application/json' },
        signal: ac.signal,
      });
    } catch (e) {
      throw new Error(`Beacon API request failed (${endpoint}): ${e?.message || 'network error'}`);
    }

    if (!res || !res.ok) {
      throw new Error(`Beacon API returned HTTP ${res?.status ?? 'error'} from ${endpoint}`);
    }

    try {
      json = await res.json();
    } catch {
      throw new Error(`Beacon API returned invalid JSON from ${endpoint}`);
    }
  } finally {
    clearTimeout(timer);
  }

  const payload = json?.data?.message?.body?.execution_payload;
  if (!payload || typeof payload !== 'object') {
    throw new Error('Beacon finalized block missing data.message.body.execution_payload.');
  }

  const blockNumber = parseBlockNumberField(payload.block_number);
  if (blockNumber === null) {
    throw new Error('Beacon finalized execution_payload missing valid block_number.');
  }
  const blockHash = normHash(payload.block_hash);
  if (!blockHash) {
    throw new Error('Beacon finalized execution_payload missing valid 32-byte block_hash.');
  }
  const stateRoot = normHash(payload.state_root);
  if (!stateRoot) {
    throw new Error('Beacon finalized execution_payload missing valid 32-byte state_root.');
  }

  return { blockNumber, blockHash, stateRoot };
}

export function gasCeilingForOp(opKind) {
  if (opKind === OP_KIND.PAY || opKind === OP_KIND.VOID || opKind === OP_KIND.CANCEL_RECOVERY) {
    return GAS_BOUNDS.BUDGET_ORDINARY_GAS;
  }
  return GAS_BOUNDS.BUDGET_HEAVY_GAS;
}

const IN_FLIGHT_STATUSES = new Set(['submitted', 'unknown', 'reorged']);
const ORDINARY_JOURNAL_KINDS = new Set(['PAY', 'VOID', 'PQVault.pay', 'PQVault.voidOp']);

/**
 * Explicit "Link or Wait" retry guardrail for ordinary PQ operations (PAY / VOID).
 * When a prior ordinary op is in flight (`submitted`, `unknown`, `reorged`) and its sequence has
 * not yet been consumed on-chain, a retry is safe ONLY if:
 *   1. Link: VOID or an explicit replacement PAY at the exact same `ordinarySeq`, OR
 *   2. Wait: `finalizedBlock.timestamp >= prior.validUntil` (never anchored to `latest`).
 */
export function evaluateRetryGuardrail({
  journal = [],
  opKind,
  sequence,
  onchainOrdinarySeq = null,
  finalizedTimestamp = null,
  explicitLink = false,
}) {
  if (opKind !== OP_KIND.PAY && opKind !== OP_KIND.VOID) {
    return { allowed: true, mode: 'none', prior: null, reason: null };
  }
  const list = Array.isArray(journal) ? journal : [];
  const prior = list.find((entry) => {
    if (!entry || !IN_FLIGHT_STATUSES.has(entry.status)) return false;
    if (!ORDINARY_JOURNAL_KINDS.has(entry.kind)) return false;
    if (entry.sequence === undefined || entry.sequence === null) return false;
    if (onchainOrdinarySeq !== null && onchainOrdinarySeq !== undefined) {
      if (BigInt(onchainOrdinarySeq) > BigInt(entry.sequence)) return false;
    }
    return true;
  });

  if (!prior) {
    return { allowed: true, mode: 'clear', prior: null, reason: null };
  }

  const priorSeq = BigInt(prior.sequence);
  const targetSeq = BigInt(sequence);
  const priorValidUntil = Number(prior.validUntil || 0);
  const finTs = finalizedTimestamp !== null && finalizedTimestamp !== undefined ? Number(finalizedTimestamp) : null;

  // Wait path: finalized L1 block timestamp has passed the prior op's validUntil
  if (priorValidUntil > 0 && finTs !== null && finTs >= priorValidUntil) {
    return { allowed: true, mode: 'wait_satisfied', prior, reason: null };
  }

  // Link path: mutual exclusion at the exact same ordinarySeq
  if (opKind === OP_KIND.VOID && targetSeq === priorSeq) {
    return { allowed: true, mode: 'linked_void', prior, reason: null };
  }
  if (opKind === OP_KIND.PAY && explicitLink && targetSeq === priorSeq) {
    return { allowed: true, mode: 'linked_replace', prior, reason: null };
  }

  const untilIso = priorValidUntil
    ? new Date(priorValidUntil * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC'
    : 'expiry';
  return {
    allowed: false,
    mode: 'blocked',
    prior,
    reason:
      `Prior operation (${prior.kind}, status: ${prior.status}) at ordinarySeq ${priorSeq} is still in flight. ` +
      `To prevent double-spend, either Link by drafting a VOID or explicit replacement PAY with Sequence=${priorSeq}, ` +
      `or Wait until Ethereum L1 finalized block time reaches ${untilIso} (finalizedTimestamp >= ${priorValidUntil || 'validUntil'}).`,
  };
}

/**
 * Evaluate chain evidence into Verified / Degraded / Disputed / Reconciling.
 */
export function evaluateChainEvidence({
  chainId,
  latestBlock = null,
  finalizedBlock = null,
  genesisHash = null,
  codeHash = null,
  expectedCodeHash = null,
  stateHash = null,
  corroborationFinalized = [],
  priorFinalized = null,
  consensusCheckpoint = null,
  checkpointBlock = null,
  reconciling = false,
  exclusiveRpc = false,
  nowSec = Math.floor(Date.now() / 1000),
  maxAgeSec = TIMING.SIGNING_FRESHNESS_MAX_SEC,
}) {
  const reasons = [];
  const cid = parseHexNum(chainId);
  const latestNum = latestBlock ? parseHexNum(latestBlock.number) : null;
  const latestHash = latestBlock ? normHash(latestBlock.hash) : null;
  const latestTs = latestBlock ? parseHexNum(latestBlock.timestamp) : null;
  const finNum = finalizedBlock ? parseHexNum(finalizedBlock.number) : null;
  const finHash = finalizedBlock ? normHash(finalizedBlock.hash) : null;
  const finTs = finalizedBlock ? parseHexNum(finalizedBlock.timestamp) : null;
  const ageSec = latestTs !== null ? Number(BigInt(Math.floor(nowSec)) - latestTs) : null;

  let disputed = false;
  let degraded = false;

  if (cid !== ETHEREUM_L1_CHAIN_ID) {
    disputed = true;
    reasons.push(`Chain ID ${cid ?? 'unknown'} is not Ethereum L1 (1).`);
  }

  let genesisVerified = false;
  if (!genesisHash) {
    degraded = true;
    reasons.push('Ethereum L1 genesis block hash was not verified.');
  } else {
    const g = normHash(genesisHash);
    if (!g || g !== ETHEREUM_L1_GENESIS_HASH) {
      disputed = true;
      reasons.push('Genesis block hash does not match Ethereum L1.');
    } else {
      genesisVerified = true;
    }
  }

  let codeVerified = null;
  if (!expectedCodeHash) {
    degraded = true;
    reasons.push('Pinned PQVault expectedCodeHash is missing; cannot verify runtime bytecode.');
  } else if (codeHash) {
    const exp = normalizeBytes32(expectedCodeHash);
    const got = normalizeBytes32(codeHash);
    if (got !== exp) {
      disputed = true;
      codeVerified = false;
      reasons.push(`Vault runtime code hash mismatch (got ${got.slice(0, 14)}…, expected ${exp.slice(0, 14)}…).`);
    } else {
      codeVerified = true;
    }
  }

  // Detect finalized-head contradiction against prior observed finalized checkpoint
  if (priorFinalized && finNum !== null && finHash) {
    const pNum = parseHexNum(priorFinalized.number);
    const pHash = normHash(priorFinalized.hash);
    if (pNum !== null && pHash) {
      if (finNum === pNum && finHash !== pHash) {
        disputed = true;
        reasons.push(`Conflicting finalized block hash at height ${finNum}.`);
      } else if (finNum < pNum) {
        disputed = true;
        reasons.push(`Finalized block rolled back from ${pNum} to ${finNum}.`);
      }
    }
  }

  // Corroborate finalized head, genesis hash, and optional vault state across independent RPC sources
  let corroborated = false;
  if (Array.isArray(corroborationFinalized) && corroborationFinalized.length > 0) {
    let agreed = 0;
    const expectedState = stateHash ? normHash(stateHash) : null;
    for (const alt of corroborationFinalized) {
      if (!alt || alt.error) {
        degraded = true;
        reasons.push('Corroboration RPC unavailable.');
        continue;
      }
      if (alt.genesisHash) {
        const altGen = normHash(alt.genesisHash);
        if (!altGen || altGen !== ETHEREUM_L1_GENESIS_HASH) {
          disputed = true;
          reasons.push('Independent RPC disagrees on Ethereum L1 genesis block hash.');
          continue;
        }
      }
      const aNum = parseHexNum(alt.number);
      const aHash = normHash(alt.hash);
      if (finNum !== null && finHash && aNum !== null && aHash) {
        if (aNum === finNum && aHash !== finHash) {
          disputed = true;
          reasons.push(`Independent RPC disagrees on finalized hash at height ${finNum}.`);
        } else if (aNum === finNum && aHash === finHash) {
          if (expectedState && alt.stateHash) {
            const altState = normHash(alt.stateHash);
            if (!altState || altState !== expectedState) {
              disputed = true;
              reasons.push(`Independent RPC disagrees on PQVault state at finalized height ${finNum}.`);
              continue;
            }
          }
          if (!alt.genesisHash || normHash(alt.genesisHash) === ETHEREUM_L1_GENESIS_HASH) {
            agreed++;
          }
        }
      }
    }
    corroborated = agreed > 0;
  }

  // Optional trusted consensus / light-client checkpoint verification (e.g. Helios)
  let checkpointVerified = false;
  if (consensusCheckpoint) {
    const cpNum = parseHexNum(consensusCheckpoint.blockNumber);
    const cpHash = consensusCheckpoint.blockHash ? normHash(consensusCheckpoint.blockHash) : null;
    const cpRoot = consensusCheckpoint.stateRoot ? normHash(consensusCheckpoint.stateRoot) : null;
    if (cpNum === null || (!cpHash && !cpRoot)) {
      disputed = true;
      reasons.push('Consensus checkpoint must provide blockNumber and blockHash and/or stateRoot.');
    } else {
      const matched = [];
      if (finalizedBlock && finNum === cpNum) matched.push(finalizedBlock);
      if (latestBlock && latestNum === cpNum) matched.push(latestBlock);
      if (checkpointBlock) {
        const cbNum = parseHexNum(checkpointBlock.number);
        if (cbNum !== cpNum) {
          disputed = true;
          reasons.push(`Checkpoint block height ${cbNum ?? 'unknown'} does not match expected ${cpNum}.`);
        } else {
          matched.push(checkpointBlock);
        }
      }

      if (matched.length === 0) {
        degraded = true;
        reasons.push(`No observed block header at consensus checkpoint height ${cpNum}.`);
      } else {
        let allOk = true;
        for (const blk of matched) {
          if (cpHash) {
            const gotHash = normHash(blk.hash);
            if (!gotHash || gotHash !== cpHash) {
              disputed = true;
              allOk = false;
              reasons.push(`Consensus checkpoint blockHash mismatch at block ${cpNum}.`);
            }
          }
          if (cpRoot) {
            const gotRoot = normHash(blk.stateRoot);
            if (!gotRoot) {
              degraded = true;
              allOk = false;
              reasons.push(`Block header at consensus checkpoint ${cpNum} is missing stateRoot.`);
            } else if (gotRoot !== cpRoot) {
              disputed = true;
              allOk = false;
              reasons.push(`Consensus checkpoint stateRoot mismatch at block ${cpNum}.`);
            }
          }
        }
        checkpointVerified = allOk;
      }
    }
  }

  // Fail-closed: a single uncorroborated public RPC can never yield Verified
  if (!exclusiveRpc && !corroborated && !checkpointVerified) {
    degraded = true;
    reasons.push(
      'Single uncorroborated public RPC cannot confirm Ethereum L1 finality. Configure a Custom RPC / Alchemy key, a Beacon API URL, or >=2 independent corroborating RPCs.'
    );
  }

  if (!latestBlock || latestNum === null || !latestHash || latestTs === null) {
    degraded = true;
    reasons.push('Latest block header unavailable.');
  } else if (ageSec !== null && ageSec > maxAgeSec) {
    degraded = true;
    reasons.push(`Latest block is stale (${ageSec}s old; max ${maxAgeSec}s for signing).`);
  }

  if (!finalizedBlock || finNum === null || !finHash) {
    degraded = true;
    reasons.push('Finalized checkpoint unavailable.');
  }

  let state = EVIDENCE_STATE.VERIFIED;
  if (disputed) state = EVIDENCE_STATE.DISPUTED;
  else if (reconciling) state = EVIDENCE_STATE.RECONCILING;
  else if (degraded) state = EVIDENCE_STATE.DEGRADED;

  return {
    state,
    reasons,
    chainId: cid !== null ? Number(cid) : null,
    blockNumber: latestNum !== null ? Number(latestNum) : null,
    blockHash: latestHash,
    blockTimestamp: latestTs !== null ? Number(latestTs) : null,
    finalizedNumber: finNum !== null ? Number(finNum) : null,
    finalizedHash: finHash,
    finalizedTimestamp: finTs !== null ? Number(finTs) : null,
    genesisVerified,
    ageSec,
    codeHash: codeHash || null,
    codeVerified,
    corroborated,
    checkpointVerified,
    exclusiveRpc: Boolean(exclusiveRpc),
  };
}

/**
 * Read PQVault state pinned to a single block hash/number via any JSON-RPC caller(method, params).
 */
export async function inspectVaultAtPinnedBlock(rpcCall, vaultAddress, opts = {}) {
  const vault = normalizeAddress(vaultAddress);
  const [chainHex, latestBlock, finalizedBlock, genesisBlock] = await Promise.all([
    rpcCall('eth_chainId', []),
    rpcCall('eth_getBlockByNumber', ['latest', false]).catch(() => null),
    rpcCall('eth_getBlockByNumber', ['finalized', false]).catch(() => null),
    rpcCall('eth_getBlockByNumber', ['0x0', false]).catch(() => null),
  ]);

  const pinTag =
    (latestBlock && normHash(latestBlock.hash) && { blockHash: normHash(latestBlock.hash), requireCanonical: true }) ||
    (latestBlock && latestBlock.number) ||
    'latest';

  const [codeHex, balHex] = await Promise.all([
    rpcCall('eth_getCode', [vault, pinTag]),
    rpcCall('eth_getBalance', [vault, pinTag]),
  ]);

  const deployed = typeof codeHex === 'string' && codeHex !== '0x' && codeHex !== '0x0';
  const codeHash = deployed ? keccak256(hexToBytes(codeHex)) : ZERO_BYTES32;
  const balanceWei = parseHexNum(balHex) ?? 0n;

  let state = null;
  let pending = null;
  let verifier = null;
  let profileId = null;
  let finalizedStateHash = null;

  if (deployed) {
    const [vsHex, prHex, verHex, pidHex] = await Promise.all([
      rpcCall('eth_call', [{ to: vault, data: VAULT_SELECTORS.vaultState }, pinTag]),
      rpcCall('eth_call', [{ to: vault, data: VAULT_SELECTORS.pendingRecovery }, pinTag]),
      rpcCall('eth_call', [{ to: vault, data: VAULT_SELECTORS.verifier }, pinTag]),
      rpcCall('eth_call', [{ to: vault, data: VAULT_SELECTORS.profileId }, pinTag]),
    ]);
    state = decodeVaultState(vsHex);
    pending = decodePendingRecovery(prHex);
    verifier = decodeAddressReturn(verHex);
    profileId = decodeBytes32Return(pidHex);

    if (
      Array.isArray(opts.corroborationRpcCalls) &&
      opts.corroborationRpcCalls.length > 0 &&
      finalizedBlock &&
      normHash(finalizedBlock.hash)
    ) {
      const finTag = { blockHash: normHash(finalizedBlock.hash), requireCanonical: true };
      const finVs = await rpcCall('eth_call', [{ to: vault, data: VAULT_SELECTORS.vaultState }, finTag]).catch(
        () => null
      );
      if (typeof finVs === 'string' && finVs.startsWith('0x') && finVs.length > 2) {
        finalizedStateHash = keccak256(hexToBytes(finVs));
      }
    }
  }

  let corroborationFinalized = [];
  if (Array.isArray(opts.corroborationRpcCalls) && opts.corroborationRpcCalls.length > 0) {
    corroborationFinalized = await Promise.all(
      opts.corroborationRpcCalls.map(async (fn) => {
        try {
          const [fin, gen] = await Promise.all([
            fn('eth_getBlockByNumber', ['finalized', false]),
            fn('eth_getBlockByNumber', ['0x0', false]).catch(() => null),
          ]);
          if (!fin || typeof fin !== 'object') return { error: 'finalized block unavailable' };
          let stateHash = null;
          if (deployed && fin.hash && normHash(fin.hash)) {
            const altVs = await fn('eth_call', [
              { to: vault, data: VAULT_SELECTORS.vaultState },
              { blockHash: normHash(fin.hash), requireCanonical: true },
            ]).catch(() => null);
            if (typeof altVs === 'string' && altVs.startsWith('0x') && altVs.length > 2) {
              stateHash = keccak256(hexToBytes(altVs));
            }
          }
          return {
            number: fin.number,
            hash: fin.hash,
            genesisHash: gen?.hash || null,
            stateHash,
          };
        } catch (e) {
          return { error: e?.message || 'rpc failed' };
        }
      })
    );
  }

  let consensusCheckpoint = opts.consensusCheckpoint || null;
  if (!consensusCheckpoint && opts.beaconUrl) {
    consensusCheckpoint = await fetchFinalizedCheckpoint(opts.beaconUrl, {
      fetchImpl: opts.fetchImpl,
      timeoutMs: opts.beaconTimeoutMs,
    });
  }

  let checkpointBlock = opts.checkpointBlock || null;
  if (consensusCheckpoint && !checkpointBlock) {
    const cpNum = parseHexNum(consensusCheckpoint.blockNumber);
    const latNum = latestBlock ? parseHexNum(latestBlock.number) : null;
    const finNum = finalizedBlock ? parseHexNum(finalizedBlock.number) : null;
    if (cpNum !== null && cpNum !== latNum && cpNum !== finNum) {
      checkpointBlock = await rpcCall('eth_getBlockByNumber', ['0x' + cpNum.toString(16), false]).catch(() => null);
    }
  }

  const expectedCodeHash =
    opts.expectedCodeHash !== undefined && opts.expectedCodeHash !== null && opts.expectedCodeHash !== ''
      ? opts.expectedCodeHash
      : opts.expectedCodeHash === ''
        ? null
        : FIRST_RELEASE_VAULT_CODE_HASH;

  const evidence = evaluateChainEvidence({
    chainId: chainHex,
    latestBlock,
    finalizedBlock,
    genesisHash: opts.genesisHash !== undefined ? opts.genesisHash : genesisBlock?.hash || null,
    codeHash: deployed ? codeHash : null,
    expectedCodeHash,
    stateHash: finalizedStateHash,
    corroborationFinalized,
    priorFinalized: opts.priorFinalized || null,
    consensusCheckpoint,
    checkpointBlock,
    reconciling: Boolean(opts.reconciling),
    exclusiveRpc: Boolean(opts.exclusiveRpc),
    nowSec: opts.nowSec ?? Math.floor(Date.now() / 1000),
    maxAgeSec: opts.maxAgeSec ?? TIMING.SIGNING_FRESHNESS_MAX_SEC,
  });

  if (deployed && profileId && profileId !== FIRST_RELEASE_PROFILE_ID && !opts.allowCustomProfile) {
    evidence.reasons.push(`Vault profileId ${profileId.slice(0, 14)}… does not match First-Release L1 ETH profile.`);
    evidence.state = EVIDENCE_STATE.DISPUTED;
  }

  return {
    vault,
    deployed,
    codeHash,
    balanceWei,
    verifier,
    profileId,
    state: state
      ? {
          ...state,
          dailyPkFingerprint: computeKeyFingerprint(state.dailyPk),
          recoveryPkFingerprint: computeKeyFingerprint(state.recoveryPk),
        }
      : null,
    pending,
    evidence,
  };
}

/**
 * Compute calldata floor and check gas estimate against engineering + EIP-7825 ceilings.
 */
export function checkGasBounds(opKind, calldataHex, estimatedGas) {
  const floorGas = computeEip7623Floor(calldataHex);
  const est = BigInt(estimatedGas);
  const ceiling = gasCeilingForOp(opKind);
  const hardCap = GAS_BOUNDS.EIP7825_70PCT_CEILING;
  const effectiveCeiling = ceiling < hardCap ? ceiling : hardCap;
  const required = est > floorGas ? est : floorGas;
  return {
    floorGas,
    estimatedGas: est,
    effectiveCeiling,
    withinBounds: required <= effectiveCeiling,
  };
}
