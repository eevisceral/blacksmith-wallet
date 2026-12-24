/**
 * Unified cross-chain USD/ETH rolling budget ledger (`global-budget.jsonl`).
 * Aggregates spend holds and commits across Ethereum (1), Base (8453),
 * Arbitrum (42161), Optimism (10), and Polygon (137) under the daemon-wide
 * spend.lock so an agent cannot bypass per-chain caps by fanning out across L2s.
 * All money math uses exact BigInt minor units (wei and USD cents). Zero npm dependencies.
 */
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { SUPPORTED_CHAIN_IDS } from '../onchain-ui/chains.mjs';

const DEFAULT_HOLD_TTL_MS = 15 * 60 * 1000;
const WEI_PER_ETH = 10n ** 18n;
const ETH_NATIVE_CHAINS = new Set([1, 8453, 84532, 42161, 10]);

function defaultHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function globalBudgetPath(homeDir = defaultHome()) {
  return join(homeDir, 'global-budget.jsonl');
}

/**
 * Parse a decimal USD string (e.g. "250.50") or number into exact BigInt cents.
 */
export function parseUsdToCents(raw, label = 'usd') {
  if (raw == null || raw === '') return null;
  if (typeof raw === 'bigint') {
    if (raw < 0n) throw new Error(`policy: ${label} must be non-negative.`);
    return raw * 100n;
  }
  const s = String(raw).trim();
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new Error(`policy: ${label} "${raw}" must be a non-negative decimal USD amount.`);
  const dollars = BigInt(m[1]);
  const fracRaw = m[2] || '';
  if (fracRaw.length > 2) {
    throw new Error(`policy: ${label} "${raw}" supports at most 2 decimal places (cents precision).`);
  }
  const cents = BigInt(fracRaw.padEnd(2, '0'));
  return dollars * 100n + cents;
}

function ceilDiv(num, den) {
  if (num <= 0n) return 0n;
  return (num + den - 1n) / den;
}

function lookupNativePriceCents(chainId, prices) {
  const cid = Number(chainId || 1);
  const chainKey = `${cid}:native`;
  if (prices[chainKey] != null) return BigInt(prices[chainKey]);
  if (ETH_NATIVE_CHAINS.has(cid)) {
    if (prices.native != null) return BigInt(prices.native);
    if (prices.eth != null) return BigInt(prices.eth);
  } else if (cid === 137) {
    if (prices.pol != null) return BigInt(prices.pol);
    if (prices.matic != null) return BigInt(prices.matic);
  }
  return null;
}

function lookupEthPriceCents(prices) {
  if (prices['1:native'] != null) return BigInt(prices['1:native']);
  if (prices.native != null) return BigInt(prices.native);
  if (prices.eth != null) return BigInt(prices.eth);
  return null;
}

function lookupTokenPriceSpec(chainId, tokenAddr, prices) {
  const t = String(tokenAddr || '').toLowerCase();
  const cid = Number(chainId || 1);
  const raw = prices[`${cid}:${t}`] ?? prices[t] ?? null;
  if (raw == null) return null;
  if (typeof raw === 'object') {
    const cents = raw.usd_cents != null ? BigInt(raw.usd_cents) : null;
    if (cents == null) return null;
    const decimals = raw.decimals != null ? Number(raw.decimals) : 18;
    return { usdCents: cents, decimals };
  }
  return { usdCents: BigInt(raw), decimals: 18 };
}

function mergePriceMaps(policyPrices, runtimePrices) {
  const out = {};
  for (const [k, v] of Object.entries(policyPrices || {})) {
    out[String(k).toLowerCase()] = v;
  }
  for (const [k, v] of Object.entries(runtimePrices || {})) {
    out[String(k).toLowerCase()] = v;
  }
  return out;
}

/**
 * Compute exact BigInt ETH-equivalent wei and USD cents valuation for a UserOp move.
 */
export function computeMoveValuation(move, { chainId = 1, globalBudget = null, prices = null } = {}) {
  const cid = Number(chainId || 1);
  const mergedPrices = mergePriceMaps(globalBudget && globalBudget.prices_usd_cents, prices);
  const nativeWei = BigInt((move && move.native) || 0n) + BigInt((move && move.relayerGasWei) || 0n);
  const unpricedAssets = [];

  let nativeUsdCents = 0n;
  let ethWei = 0n;

  if (nativeWei > 0n) {
    const nativePrice = lookupNativePriceCents(cid, mergedPrices);
    if (nativePrice != null) {
      nativeUsdCents = ceilDiv(nativeWei * nativePrice, WEI_PER_ETH);
    } else {
      unpricedAssets.push(`${cid}:native`);
    }
    if (ETH_NATIVE_CHAINS.has(cid)) {
      ethWei += nativeWei;
    } else if (nativeUsdCents > 0n) {
      const ethPrice = lookupEthPriceCents(mergedPrices);
      if (ethPrice != null && ethPrice > 0n) {
        ethWei += ceilDiv(nativeUsdCents * WEI_PER_ETH, ethPrice);
      }
    }
  }

  let erc20UsdCents = 0n;
  const erc20Totals = new Map();
  for (const [tok, amt] of (move && move.spent) || []) {
    const k = String(tok).toLowerCase();
    erc20Totals.set(k, (erc20Totals.get(k) || 0n) + BigInt(amt || 0n));
  }
  for (const [tok, , amt] of (move && move.allow) || []) {
    const k = String(tok).toLowerCase();
    const v = BigInt(amt || 0n);
    if (v > 0n) {
      erc20Totals.set(k, (erc20Totals.get(k) || 0n) + v);
    }
  }

  const ethPrice = lookupEthPriceCents(mergedPrices);
  for (const [tok, amt] of erc20Totals) {
    if (amt <= 0n) continue;
    const spec = lookupTokenPriceSpec(cid, tok, mergedPrices);
    if (!spec) {
      unpricedAssets.push(`${cid}:${tok}`);
      continue;
    }
    const unit = 10n ** BigInt(spec.decimals);
    const cents = ceilDiv(amt * spec.usdCents, unit);
    erc20UsdCents += cents;
    if (ethPrice != null && ethPrice > 0n && cents > 0n) {
      ethWei += ceilDiv(cents * WEI_PER_ETH, ethPrice);
    }
  }

  const usdCents = nativeUsdCents + erc20UsdCents;
  return {
    chainId: cid,
    ethWei,
    usdCents,
    unpricedAssets,
    breakdown: {
      nativeWei,
      nativeUsdCents,
      erc20UsdCents,
    },
  };
}

export function readGlobalBudgetRecords(homeDir = defaultHome()) {
  const p = globalBudgetPath(homeDir);
  if (!existsSync(p)) return [];
  const raw = readFileSync(p, 'utf8');
  const out = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const rec = JSON.parse(trimmed);
      if (rec && typeof rec === 'object' && rec.opHash) out.push(rec);
    } catch {
      // Ignore truncated trailing crash line.
    }
  }
  return out;
}

export function appendGlobalBudgetRecord(homeDir, record) {
  const p = globalBudgetPath(homeDir);
  mkdirSync(dirname(p), { recursive: true });
  const existed = existsSync(p);
  appendFileSync(p, JSON.stringify(record) + '\n', { mode: 0o600 });
  if (!existed) {
    try {
      chmodSync(p, 0o600);
    } catch {
    }
  }
  return record;
}

export function resolveActiveGlobalEntries(
  records,
  { now = Date.now(), holdTtlMs = DEFAULT_HOLD_TTL_MS, excludeOpHash = '' } = {},
) {
  const excl = String(excludeOpHash || '').toLowerCase();
  const committed = new Map();
  const holds = new Map();

  for (const rec of records || []) {
    const h = String(rec.opHash || '').toLowerCase();
    if (!h) continue;
    if (rec.type === 'commit') {
      if (!committed.has(h)) committed.set(h, rec);
      holds.delete(h);
    } else if (rec.type === 'hold') {
      if (!committed.has(h)) holds.set(h, rec);
    }
  }

  const active = [];
  for (const [h, rec] of committed) {
    if (h !== excl) active.push(rec);
  }
  for (const [h, rec] of holds) {
    if (h === excl) continue;
    const ts = Number(rec.ts || 0);
    if (now - ts <= holdTtlMs) active.push(rec);
  }
  return { committed, active };
}

export function aggregateGlobalWindow(activeEntries, { now = Date.now(), windowMs, chains = null } = {}) {
  const cutoff = now - windowMs;
  const chainSet = Array.isArray(chains) && chains.length ? new Set(chains.map(Number)) : null;
  let ethWei = 0n;
  let usdCents = 0n;
  let ops = 0;
  const byChain = {};

  for (const rec of activeEntries || []) {
    const ts = Number(rec.ts || 0);
    if (ts < cutoff) continue;
    const cid = rec.chainId != null ? Number(rec.chainId) : null;
    if (chainSet && cid != null && !chainSet.has(cid)) continue;
    const e = BigInt(rec.ethWei || 0);
    const u = BigInt(rec.usdCents || 0);
    ethWei += e;
    usdCents += u;
    ops += 1;
    const ck = cid != null ? String(cid) : 'unknown';
    if (!byChain[ck]) byChain[ck] = { ethWei: 0n, usdCents: 0n, ops: 0 };
    byChain[ck].ethWei += e;
    byChain[ck].usdCents += u;
    byChain[ck].ops += 1;
  }

  return { ethWei, usdCents, ops, byChain };
}

function hasAnyUsdLimit(gb) {
  if (gb.max_usd_cents_per_op != null) return true;
  for (const win of Object.values(gb.windows || {})) {
    if (win && win.max_usd_cents != null) return true;
  }
  return false;
}

/**
 * Check a proposed UserOp move against the cross-chain global USD/ETH budget.
 * Caller must hold spend.lock when invoking during reserveSpend.
 */
export function checkGlobalBudget({
  homeDir = defaultHome(),
  move,
  policy,
  chainId = 1,
  opHash = '',
  now = Date.now(),
  prices = null,
} = {}) {
  const gb = policy && policy.global_budget;
  if (!gb || gb.enabled === false) {
    return { ok: true, skipped: true, error: '', valuation: null };
  }

  const cid = chainId != null ? Number(chainId) : 1;
  const trackedChains = Array.isArray(gb.chains) && gb.chains.length ? gb.chains : SUPPORTED_CHAIN_IDS;
  const valuation = computeMoveValuation(move, { chainId: cid, globalBudget: gb, prices });

  const usdRequired = hasAnyUsdLimit(gb);
  if (usdRequired && gb.fail_closed_unpriced !== false && valuation.unpricedAssets.length > 0) {
    return {
      ok: false,
      skipped: false,
      valuation,
      error: `policy: global_budget cannot price asset(s) ${valuation.unpricedAssets.join(', ')} (fail-closed). Configure global_budget.prices_usd_cents or pass runtime prices.`,
    };
  }

  if (gb.max_eth_wei_per_op != null && valuation.ethWei > gb.max_eth_wei_per_op) {
    return {
      ok: false,
      skipped: false,
      valuation,
      error: `policy: global_budget per-op ETH spend ${valuation.ethWei} wei on chain ${cid} exceeds max_eth_wei_per_op ${gb.max_eth_wei_per_op}.`,
    };
  }

  if (gb.max_usd_cents_per_op != null && valuation.usdCents > gb.max_usd_cents_per_op) {
    return {
      ok: false,
      skipped: false,
      valuation,
      error: `policy: global_budget per-op USD spend ${valuation.usdCents} cents on chain ${cid} exceeds max_usd_cents_per_op ${gb.max_usd_cents_per_op}.`,
    };
  }

  const records = readGlobalBudgetRecords(homeDir);
  const { committed, active } = resolveActiveGlobalEntries(records, { now, excludeOpHash: opHash });
  if (opHash && committed.has(String(opHash).toLowerCase())) {
    return { ok: true, skipped: false, alreadyCommitted: true, valuation, error: '' };
  }

  for (const [durKey, win] of Object.entries(gb.windows || {})) {
    const windowMs = Number(win.seconds) * 1000;
    const agg = aggregateGlobalWindow(active, { now, windowMs, chains: trackedChains });
    if (win.max_eth_wei != null) {
      const nextEth = agg.ethWei + valuation.ethWei;
      if (nextEth > win.max_eth_wei) {
        return {
          ok: false,
          skipped: false,
          valuation,
          error: `policy: cross-chain global_budget ${durKey} ETH spend ${nextEth} wei (chain ${cid} + prior ${agg.ethWei} wei across chains) exceeds cap ${win.max_eth_wei}.`,
        };
      }
    }
    if (win.max_usd_cents != null) {
      const nextUsd = agg.usdCents + valuation.usdCents;
      if (nextUsd > win.max_usd_cents) {
        return {
          ok: false,
          skipped: false,
          valuation,
          error: `policy: cross-chain global_budget ${durKey} USD spend ${nextUsd} cents (chain ${cid} + prior ${agg.usdCents} cents across chains) exceeds cap ${win.max_usd_cents}.`,
        };
      }
    }
  }

  return { ok: true, skipped: false, alreadyCommitted: false, valuation, error: '' };
}

/**
 * Record a cross-chain global budget hold or commit entry. Caller must hold spend.lock.
 */
export function recordGlobalBudgetEntry({
  homeDir = defaultHome(),
  type = 'hold',
  opHash,
  chainId = 1,
  valuation,
  ts = Date.now(),
  session = '',
  namespace = '',
} = {}) {
  if (!valuation) return null;
  return appendGlobalBudgetRecord(homeDir, {
    type: type === 'commit' ? 'commit' : 'hold',
    opHash: String(opHash || '').toLowerCase(),
    ts: Number(ts),
    chainId: chainId != null ? Number(chainId) : null,
    ethWei: valuation.ethWei.toString(),
    usdCents: valuation.usdCents.toString(),
    ...(session ? { session: String(session).toLowerCase() } : {}),
    ...(namespace ? { namespace } : {}),
  });
}

/**
 * Inspect current cross-chain rolling budget usage and remaining headroom.
 */
export function getGlobalBudgetStatus({ homeDir = defaultHome(), policy = null, now = Date.now() } = {}) {
  const gb = policy && policy.global_budget;
  const records = readGlobalBudgetRecords(homeDir);
  const { active } = resolveActiveGlobalEntries(records, { now });
  const trackedChains = gb && Array.isArray(gb.chains) && gb.chains.length ? gb.chains : SUPPORTED_CHAIN_IDS;
  const windows = {};

  for (const [durKey, win] of Object.entries((gb && gb.windows) || {})) {
    const agg = aggregateGlobalWindow(active, { now, windowMs: Number(win.seconds) * 1000, chains: trackedChains });
    const byChain = {};
    for (const [ck, c] of Object.entries(agg.byChain)) {
      byChain[ck] = { ethWei: c.ethWei.toString(), usdCents: c.usdCents.toString(), ops: c.ops };
    }
    windows[durKey] = {
      seconds: win.seconds,
      ops: agg.ops,
      ethWeiSpent: agg.ethWei.toString(),
      ethWeiCap: win.max_eth_wei != null ? win.max_eth_wei.toString() : null,
      ethWeiRemaining:
        win.max_eth_wei != null ? (win.max_eth_wei > agg.ethWei ? (win.max_eth_wei - agg.ethWei).toString() : '0') : null,
      usdCentsSpent: agg.usdCents.toString(),
      usdCentsCap: win.max_usd_cents != null ? win.max_usd_cents.toString() : null,
      usdCentsRemaining:
        win.max_usd_cents != null
          ? (win.max_usd_cents > agg.usdCents ? (win.max_usd_cents - agg.usdCents).toString() : '0')
          : null,
      byChain,
    };
  }

  return {
    enabled: Boolean(gb && gb.enabled !== false),
    chains: [...trackedChains],
    activeEntries: active.length,
    maxEthWeiPerOp: gb && gb.max_eth_wei_per_op != null ? gb.max_eth_wei_per_op.toString() : null,
    maxUsdCentsPerOp: gb && gb.max_usd_cents_per_op != null ? gb.max_usd_cents_per_op.toString() : null,
    windows,
  };
}
