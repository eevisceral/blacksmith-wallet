/**
 * One-click cross-chain Freeze-All kill switch (`mcp/freeze-all.mjs`).
 * Atomically trips the local circuit breaker (root + namespaces), locks all keystores,
 * purges held signed UserOps, tombstones every active session key, revokes active
 * sub-agent delegations, bumps the local revocation epoch, and builds per-chain
 * on-chain revocation payloads (`bumpEpoch()`, `setPaused(true)`, `invalidateNonce()`,
 * and `disable()`) across Ethereum (1), Base (8453), Arbitrum (42161), Optimism (10),
 * and Polygon (137). Zero npm dependencies.
 */
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  SESSION_KEY_VALIDATOR,
  encodeExecuteBatch,
  isAddress,
} from '../onchain-ui/kernel.mjs';
import {
  CHAINS,
  CHAIN_RPC_ENV,
  SUPPORTED_CHAIN_IDS,
  normChain,
} from '../onchain-ui/chains.mjs';
import {
  encodeBumpEpoch,
  encodeExecute as encodeErc7579Execute,
  encodeSetHookPaused,
} from './adapters/erc7579-v07.mjs';
import { keystoreLock, relayerLock } from './keystore.mjs';
import {
  encodeDisableSessionExecute,
  encodeInvalidateNonceExecute,
  sessionDropAllLocal,
  sessionListLocal,
  sessionLock,
} from './session.mjs';
import { encodeSessionDisableCall, purgeAllSignedSessions } from './aa-sign.mjs';
import { blacksmithHome, loadPolicy } from './policy.mjs';
import { recordAuditSafe } from './audit.mjs';
import {
  BREAKER_STATES,
  dispatchWebhookAlert,
  tripBreaker,
} from './monitor.mjs';
import {
  bumpRevocationEpoch,
  getRevocationEpoch,
  recordTombstone,
} from './tombstone.mjs';
import { listDelegations, revokeDelegation } from './delegation.mjs';
import { startSpan } from './telemetry.mjs';

export const FREEZE_CHAINS = Object.freeze([...SUPPORTED_CHAIN_IDS]);

function normalizeChains(chains) {
  if (!chains || (Array.isArray(chains) && chains.length === 0)) {
    return [...FREEZE_CHAINS];
  }
  const list = Array.isArray(chains) ? chains : String(chains).split(',').map((s) => s.trim()).filter(Boolean);
  const unique = [];
  const seen = new Set();
  for (const item of list) {
    const cid = normChain(item);
    if (!seen.has(cid)) {
      seen.add(cid);
      unique.push(cid);
    }
  }
  return unique;
}

function discoverNamespaces(homeDir) {
  const nsRoot = join(homeDir, 'namespaces');
  if (!existsSync(nsRoot)) return [];
  try {
    return readdirSync(nsRoot, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name);
  } catch {
    return [];
  }
}

function resolveChainAddr(singleAddr, perChainMap, chainId) {
  const mapped = perChainMap && (perChainMap[chainId] || perChainMap[String(chainId)]);
  const raw = mapped || singleAddr || '';
  return isAddress(String(raw).trim()) ? String(raw).trim().toLowerCase() : '';
}

/**
 * Build deterministic per-chain on-chain revocation payloads across all configured chains.
 */
export function buildChainFreezePayloads({
  chains = FREEZE_CHAINS,
  account = '',
  sessions = [],
  validator = '',
  validators = null,
  spendHook = '',
  spendHooks = null,
  invalidateNonce = 1n,
} = {}) {
  const chainIds = normalizeChains(chains);
  const normAccount = isAddress(String(account || '').trim()) ? String(account).trim().toLowerCase() : '';
  const uniqueSessions = [
    ...new Set((sessions || []).map((a) => String(a || '').trim().toLowerCase()).filter(isAddress)),
  ];

  const disableIndividual = uniqueSessions.map((sk) => ({
    session: sk,
    callData: encodeDisableSessionExecute(sk),
  }));
  let batchDisableCallData = '';
  if (uniqueSessions.length === 1) {
    batchDisableCallData = disableIndividual[0].callData;
  } else if (uniqueSessions.length > 1) {
    batchDisableCallData = encodeExecuteBatch(
      uniqueSessions.map((sk) => ({
        to: SESSION_KEY_VALIDATOR,
        value: 0n,
        data: encodeSessionDisableCall(sk),
      })),
    );
  }

  const invalidateNonceCallData = encodeInvalidateNonceExecute(invalidateNonce);
  const rawBumpEpoch = encodeBumpEpoch({ wrapExecute: false });
  const rawPauseHook = encodeSetHookPaused({ paused: true });

  return chainIds.map((chainId) => {
    const valAddr = resolveChainAddr(validator, validators, chainId);
    const hookAddr = resolveChainAddr(spendHook, spendHooks, chainId);
    return {
      chainId,
      chainName: CHAINS[chainId] ? CHAINS[chainId].name : `chain-${chainId}`,
      rpcEnv: CHAIN_RPC_ENV[chainId] || '',
      account: normAccount,
      erc7579: {
        validator: valAddr || null,
        bumpEpochRawCallData: rawBumpEpoch,
        bumpEpochCallData: valAddr ? encodeBumpEpoch({ validator: valAddr, wrapExecute: true }) : rawBumpEpoch,
        spendHook: hookAddr || null,
        pauseHookRawCallData: rawPauseHook,
        pauseHookCallData: hookAddr ? encodeErc7579Execute(hookAddr, 0n, rawPauseHook) : rawPauseHook,
      },
      kernelV2: {
        validator: SESSION_KEY_VALIDATOR,
        invalidateNonce: BigInt(invalidateNonce).toString(),
        invalidateNonceCallData,
        disableSessions: disableIndividual,
        batchDisableCallData,
      },
    };
  });
}

/**
 * Execute one-click cross-chain Freeze-All atomically.
 */
export async function executeFreezeAll({
  reason = 'Cross-chain Freeze-All kill switch triggered',
  actor = 'operator',
  account = '',
  chains = FREEZE_CHAINS,
  extraSessions = [],
  validator = '',
  validators = null,
  spendHook = '',
  spendHooks = null,
  invalidateNonce = 1n,
  keepSessions = false,
  broadcastFn = null,
  now = Date.now(),
  homeDir = blacksmithHome(),
  fetchFn = globalThis.fetch,
} = {}) {
  const span = startSpan('freeze_all.execute', {
    homeDir,
    now,
    attributes: { actor, account: isAddress(account) ? account.toLowerCase() : '' },
  });

  try {
    let pol = null;
    try {
      pol = loadPolicy();
    } catch {
    }

    const normAccount = isAddress(String(account || '').trim()) ? String(account).trim().toLowerCase() : '';

    // 1. Trip local circuit breaker at root + every configured namespace.
    const breaker = tripBreaker({
      reason,
      rule: 'freeze_all',
      actor,
      policy: pol,
      now,
      homeDir,
      fetchFn,
    });

    const namespaces = discoverNamespaces(homeDir);
    const namespaceBreakers = {};
    for (const ns of namespaces) {
      const nsDir = join(homeDir, 'namespaces', ns);
      namespaceBreakers[ns] = tripBreaker({
        reason,
        rule: 'freeze_all',
        actor,
        policy: pol,
        now,
        homeDir: nsDir,
        fetchFn,
      });
    }

    // 2. Lock all keystores in memory and purge any held pre-signed UserOps.
    keystoreLock();
    relayerLock();
    sessionLock('*');
    const purgedSignedOps = purgeAllSignedSessions();

    // 3. Tombstone all active local session keys (root + namespaces + extraSessions) and bump epoch.
    const tombstonedSessions = new Set();
    const dropFromScope = (ns) => {
      if (keepSessions) {
        const listed = sessionListLocal(ns);
        for (const item of listed) {
          if (item && isAddress(item.address)) {
            const addr = item.address.toLowerCase();
            recordTombstone({
              address: addr,
              reason,
              actor,
              account: normAccount,
              homeDir,
              now,
            });
            tombstonedSessions.add(addr);
          }
        }
        return;
      }
      const dropped = sessionDropAllLocal(ns, {
        bumpEpoch: false,
        reason,
        actor,
        account: normAccount,
        now,
      });
      for (const addr of dropped) {
        if (isAddress(addr)) tombstonedSessions.add(addr.toLowerCase());
      }
    };

    dropFromScope(undefined);
    for (const ns of namespaces) {
      dropFromScope(ns);
    }

    for (const extra of extraSessions || []) {
      const a = String(extra || '').trim();
      if (!isAddress(a)) continue;
      recordTombstone({
        address: a,
        reason,
        actor,
        account: normAccount,
        homeDir,
        now,
      });
      tombstonedSessions.add(a.toLowerCase());
    }

    const epochRec = bumpRevocationEpoch({
      account: normAccount,
      reason,
      actor,
      homeDir,
      now,
    });
    const revocationEpoch = epochRec ? Number(epochRec.epoch) : getRevocationEpoch({ homeDir, account: normAccount });

    // Revoke all active sub-agent delegations so no child capability survives freeze-all.
    const revokedDelegations = [];
    try {
      const activeDelegations = listDelegations({ homeDir, includeRevoked: false });
      for (const dlg of activeDelegations) {
        try {
          revokeDelegation(dlg.id || dlg.token_hash, { reason, actor, homeDir, now });
          revokedDelegations.push(dlg.id || dlg.token_hash);
        } catch {
        }
      }
    } catch {
    }

    const tombstonedList = [...tombstonedSessions];

    // 4. Build per-chain revocation payloads across all configured chains.
    const perChainPayloads = buildChainFreezePayloads({
      chains,
      account: normAccount,
      sessions: tombstonedList,
      validator,
      validators,
      spendHook,
      spendHooks,
      invalidateNonce,
    });

    const broadcastResults = [];
    if (typeof broadcastFn === 'function') {
      for (const payload of perChainPayloads) {
        try {
          const res = await broadcastFn(payload);
          broadcastResults.push({ chainId: payload.chainId, ok: true, result: res });
        } catch (e) {
          broadcastResults.push({
            chainId: payload.chainId,
            ok: false,
            error: (e && e.message) || String(e),
          });
        }
      }
    }

    // 5. Record audit entry + webhook alert + telemetry span.
    recordAuditSafe(
      {
        event: 'FREEZE_ALL',
        account: normAccount,
        actor,
        decision: BREAKER_STATES.TRIPPED,
        result: 'freeze_all_executed',
        details: {
          reason,
          chains: perChainPayloads.map((p) => p.chainId),
          tombstoned_sessions_count: tombstonedList.length,
          tombstoned_sessions: tombstonedList,
          revoked_delegations_count: revokedDelegations.length,
          purged_signed_ops: purgedSignedOps,
          revocation_epoch: revocationEpoch,
          namespaces_frozen: namespaces,
        },
      },
      { homeDir, now },
    );

    void dispatchWebhookAlert(
      {
        event: 'FREEZE_ALL',
        state: breaker.state,
        reason,
        actor,
        account: normAccount,
        chains: perChainPayloads.map((p) => p.chainId),
        tombstoned_sessions_count: tombstonedList.length,
        revocation_epoch: revocationEpoch,
      },
      { policy: pol, fetchFn },
    );

    span.end({
      status: 'OK',
      attributes: {
        chains_count: perChainPayloads.length,
        tombstoned_sessions_count: tombstonedList.length,
        revoked_delegations_count: revokedDelegations.length,
        revocation_epoch: revocationEpoch,
      },
    });

    return {
      ok: true,
      breaker,
      namespaceBreakers,
      locked: { owner: true, relayer: true, session: true },
      purgedSignedOps,
      tombstonedSessions: tombstonedList,
      revokedDelegations,
      revocationEpoch,
      chains: perChainPayloads.map((p) => p.chainId),
      perChainPayloads,
      ...(broadcastResults.length ? { broadcastResults } : {}),
    };
  } catch (e) {
    span.end({ status: 'ERROR', message: (e && e.message) || String(e) });
    throw e;
  }
}
