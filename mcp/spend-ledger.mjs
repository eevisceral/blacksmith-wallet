/**
 * Append-only, file-locked spend ledger (spend.jsonl) with backwards-compatible
 * spend.json summary snapshot. Zero npm dependencies.
 */
import {
  appendFileSync,
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  fsyncSync,
  mkdtempSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';

const LOCK_TIMEOUT_MS = 5000;
const DEFAULT_HOLD_TTL_MS = 15 * 60 * 1000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function readAmount(value) {
  if ((typeof value !== 'string' && !Number.isSafeInteger(value)) || !/^\d+$/.test(String(value))) {
    throw new Error('Invalid ledger amount');
  }
  return BigInt(value);
}

function syncDirectory(path) {
  const fd = openSync(path, 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

export function spendJsonPath(homeDir) {
  return join(homeDir, 'spend.json');
}

export function spendLedgerPath(homeDir) {
  return join(homeDir, 'spend.jsonl');
}

function spendLockPath(homeDir) {
  return join(homeDir, 'spend.lock');
}

/**
 * Acquire an atomic POSIX lockfile (O_CREAT | O_EXCL) across processes.
 */
export function withSpendLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = spendLockPath(homeDir);
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd = null;
  let delay = 5;

  while (fd === null) {
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      writeFileSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now() }) + '\n');
      closeSync(fd);
      break;
    } catch (e) {
      if (!e || e.code !== 'EEXIST') throw e;
      if (Date.now() >= deadline) {
        throw new Error(`spend ledger lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
      }
      sleepSync(delay);
      delay = Math.min(delay * 2, 40);
    }
  }

  try {
    return fn();
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {
    }
  }
}

export function readLegacySpend(homeDir) {
  const p = spendJsonPath(homeDir);
  let raw;
  try { raw = readFileSync(p, 'utf8'); } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  try {
    const j = JSON.parse(raw);
    const native = readAmount(j?.native);
    const spent = {};
    const allow = {};
    for (const [k, v] of Object.entries(j.spent || {})) spent[k.toLowerCase()] = readAmount(v);
    for (const [tok, sp] of Object.entries(j.allow || {})) {
      const t = tok.toLowerCase();
      allow[t] = {};
      for (const [s, v] of Object.entries(sp || {})) allow[t][s.toLowerCase()] = readAmount(v);
    }
    return {
      native,
      spent,
      allow,
      ops: { ...(j.ops || {}) },
    };
  } catch {
    throw new Error('spend.json is malformed. Restore the spending ledger before continuing.');
  }
}

export function writeLegacySpend(homeDir, book) {
  const spent = {};
  const allow = {};
  for (const [k, v] of Object.entries(book.spent)) spent[k] = v.toString();
  for (const [tok, sp] of Object.entries(book.allow)) {
    allow[tok] = {};
    for (const [s, v] of Object.entries(sp)) allow[tok][s] = v.toString();
  }
  const p = spendJsonPath(homeDir);
  mkdirSync(dirname(p), { recursive: true });
  const temp = mkdtempSync(join(dirname(p), '.spend-'));
  const pending = join(temp, 'snapshot');
  try {
    const fd = openSync(pending, 'wx', 0o600);
    try {
      writeFileSync(fd, JSON.stringify({ native: book.native.toString(), spent, allow, ops: book.ops }) + '\n');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(pending, p);
    syncDirectory(dirname(p));
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

export function readLedgerRecords(homeDir) {
  const p = spendLedgerPath(homeDir);
  let raw;
  try { raw = readFileSync(p, 'utf8'); } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
  const out = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const r = JSON.parse(trimmed);
      if (typeof r?.opHash !== 'string' || !r.opHash || !Number.isFinite(r.ts)) throw new Error('Invalid record');
      if (r.type === 'gas_revert') {
        readAmount(r.gasWei);
        readAmount(r.relayerGasWei);
      } else {
        if (r.type !== 'hold' && r.type !== 'commit') throw new Error('Invalid record type');
        if (!Array.isArray(r.spent) || !Array.isArray(r.allow)) throw new Error('Missing spend details');
        readAmount(r.native);
        deserializeMove(r);
      }
      out.push(r);
    } catch {
      throw new Error('spend.jsonl is malformed. Restore the spending ledger before continuing.');
    }
  }
  return out;
}

export function appendLedgerRecord(homeDir, record) {
  const p = spendLedgerPath(homeDir);
  mkdirSync(dirname(p), { recursive: true });
  const existed = existsSync(p);
  appendFileSync(p, JSON.stringify(record) + '\n', { mode: 0o600, flush: true });
  if (!existed) {
    syncDirectory(dirname(p));
    try {
      chmodSync(p, 0o600);
    } catch {
    }
  }
}

export function serializeMove(move) {
  const byRecipient = {};
  for (const [addr, flow] of Object.entries(move.byRecipient || {})) {
    const erc20 = {};
    for (const [tok, amt] of Object.entries(flow.erc20 || {})) {
      erc20[tok] = amt.toString();
    }
    byRecipient[addr] = {
      native: (flow.native || 0n).toString(),
      erc20,
    };
  }
  const prefund = move.prefund || 0n;
  const relayerGasWei = move.relayerGasWei || 0n;
  const gasWei = move.gasWei != null ? move.gasWei : prefund + relayerGasWei;
  const paymasterGasWei = move.paymasterGasWei || 0n;
  const paymaster = move.paymaster ? String(move.paymaster).toLowerCase() : '';
  return {
    native: (move.native || 0n).toString(),
    prefund: prefund.toString(),
    gasWei: gasWei.toString(),
    relayerGasWei: relayerGasWei.toString(),
    ...(paymasterGasWei > 0n ? { paymasterGasWei: paymasterGasWei.toString() } : {}),
    ...(paymaster ? { paymaster } : {}),
    ...(move.ethWei != null ? { ethWei: BigInt(move.ethWei).toString() } : {}),
    ...(move.usdCents != null ? { usdCents: BigInt(move.usdCents).toString() } : {}),
    spent: (move.spent || []).map(([t, a]) => [t, a.toString()]),
    allow: (move.allow || []).map(([t, s, a, k]) => [t, s, a.toString(), k]),
    byRecipient,
  };
}

export function deserializeMove(rec) {
  const byRecipient = {};
  for (const [addr, flow] of Object.entries(rec.byRecipient || {})) {
    const erc20 = {};
    for (const [tok, amt] of Object.entries((flow && flow.erc20) || {})) {
      erc20[tok.toLowerCase()] = readAmount(amt);
    }
    byRecipient[addr.toLowerCase()] = {
      native: readAmount(flow?.native ?? 0),
      erc20,
    };
  }
  const prefund = readAmount(rec.prefund ?? 0);
  const relayerGasWei = readAmount(rec.relayerGasWei ?? 0);
  const gasWei = rec.gasWei != null ? readAmount(rec.gasWei) : prefund + relayerGasWei;
  const paymasterGasWei = readAmount(rec.paymasterGasWei ?? 0);
  const paymaster = rec.paymaster ? String(rec.paymaster).toLowerCase() : '';
  return {
    native: readAmount(rec.native ?? 0),
    prefund,
    gasWei,
    relayerGasWei,
    paymasterGasWei,
    paymaster,
    spent: (rec.spent || []).map(([t, a]) => [String(t).toLowerCase(), readAmount(a)]),
    allow: (rec.allow || []).map(([t, s, a, k]) => [String(t).toLowerCase(), String(s).toLowerCase(), readAmount(a), k]),
    byRecipient,
  };
}

/**
 * Resolve active deduplicated ledger entries:
 * - Committed records are permanent.
 * - Hold records are active if uncommitted and within holdTtlMs.
 * - Optionally exclude `excludeOpHash` (used when re-checking or committing the same op).
 */
export function resolveActiveEntries(records, { now = Date.now(), holdTtlMs = DEFAULT_HOLD_TTL_MS, excludeOpHash = '' } = {}) {
  const excl = String(excludeOpHash || '').toLowerCase();
  const committed = new Map();
  const holds = new Map();

  for (const rec of records) {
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
  active.sort((a, b) => Number(a.ts || 0) - Number(b.ts || 0));
  return { committed, holds, active };
}

function addMoveToAgg(agg, move) {
  agg.native += move.native;
  agg.prefund += move.prefund;
  agg.gasWei += move.gasWei;
  agg.relayerGasWei += move.relayerGasWei;
  agg.paymasterGasWei += move.paymasterGasWei;
  if (move.paymaster && move.paymasterGasWei > 0n) {
    if (!agg.byPaymaster[move.paymaster]) {
      agg.byPaymaster[move.paymaster] = { gasWei: 0n, opCount: 0 };
    }
    agg.byPaymaster[move.paymaster].gasWei += move.paymasterGasWei;
    agg.byPaymaster[move.paymaster].opCount += 1;
  }
  for (const [tok, amt] of move.spent) {
    agg.spent[tok] = (agg.spent[tok] || 0n) + amt;
  }
  for (const [tok, spender, amt, kind] of move.allow) {
    if (!agg.allow[tok]) agg.allow[tok] = {};
    const cur = agg.allow[tok][spender] || 0n;
    agg.allow[tok][spender] = kind === 'set' ? amt : cur + amt;
  }
  for (const [addr, flow] of Object.entries(move.byRecipient || {})) {
    if (!agg.byRecipient[addr]) agg.byRecipient[addr] = { native: 0n, erc20: {} };
    agg.byRecipient[addr].native += flow.native || 0n;
    for (const [tok, amt] of Object.entries(flow.erc20 || {})) {
      agg.byRecipient[addr].erc20[tok] = (agg.byRecipient[addr].erc20[tok] || 0n) + amt;
    }
  }
}

export function emptyAgg() {
  return {
    native: 0n,
    prefund: 0n,
    gasWei: 0n,
    relayerGasWei: 0n,
    paymasterGasWei: 0n,
    byPaymaster: {},
    spent: {},
    allow: {},
    byRecipient: {},
    ops: {},
    opCount: 0,
    lastOpTs: 0,
  };
}

/**
 * Compute lifetime book combining spend.jsonl active entries + legacy spend.json floor.
 */
export function buildLifetimeBook(activeEntries, legacy) {
  const agg = emptyAgg();
  const journal = emptyAgg();
  // The snapshot already includes its listed operations. Only replay new
  // moves against its balances, including absolute allowance replacements.
  if (legacy) {
    agg.native = legacy.native;
    agg.spent = { ...legacy.spent };
    for (const [token, allowances] of Object.entries(legacy.allow || {})) {
      agg.allow[token] = { ...allowances };
    }
    for (const [hash, included] of Object.entries(legacy.ops || {})) {
      if (included) agg.ops[hash.toLowerCase()] = true;
    }
  }
  for (const rec of activeEntries) {
    const h = String(rec.opHash).toLowerCase();
    const move = deserializeMove(rec);
    if (legacy) addMoveToAgg(journal, move);
    if (agg.ops[h]) {
      move.native = 0n;
      move.spent = [];
      move.allow = [];
    }
    addMoveToAgg(agg, move);
    agg.ops[h] = true;
    agg.opCount += 1;
    const ts = Number(rec.ts || 0);
    if (ts > agg.lastOpTs) agg.lastOpTs = ts;
  }
  // A stale snapshot must not reduce independently reconstructible totals.
  if (journal.native > agg.native) agg.native = journal.native;
  for (const [token, amount] of Object.entries(journal.spent)) {
    if (amount > (agg.spent[token] || 0n)) agg.spent[token] = amount;
  }
  for (const [token, allowances] of Object.entries(journal.allow)) {
    agg.allow[token] ||= {};
    for (const [spender, amount] of Object.entries(allowances)) {
      if (amount > (agg.allow[token][spender] || 0n)) agg.allow[token][spender] = amount;
    }
  }
  return agg;
}

/**
 * Aggregate active entries within [now - windowMs, now], optionally filtered by chainId/session.
 */
export function aggregateWindow(activeEntries, { now = Date.now(), windowMs, chainId = null, session = '' } = {}) {
  const cutoff = now - windowMs;
  const agg = emptyAgg();
  const wantChain = chainId != null ? Number(chainId) : null;
  const wantSession = session ? String(session).toLowerCase() : '';

  for (const rec of activeEntries) {
    const ts = Number(rec.ts || 0);
    if (ts < cutoff) continue;
    if (wantChain != null && Number(rec.chainId) !== wantChain) continue;
    if (wantSession && String(rec.session || '').toLowerCase() !== wantSession) continue;
    addMoveToAgg(agg, deserializeMove(rec));
    agg.ops[String(rec.opHash).toLowerCase()] = true;
    agg.opCount += 1;
    if (ts > agg.lastOpTs) agg.lastOpTs = ts;
  }
  return agg;
}

/**
 * Append a reverted/failed gas-burn record under the spend lock so gas griefing
 * via intentionally reverting UserOps is bounded by rolling gas & revert caps.
 */
export function recordRevertedGas(
  homeDir,
  { opHash = '', gasWei = 0n, relayerGasWei = 0n, chainId = null, session = '', namespace = '', reason = '', now = Date.now() } = {},
) {
  const g = BigInt(gasWei || 0n);
  const rg = BigInt(relayerGasWei || 0n);
  if (g <= 0n && rg <= 0n) return null;
  const h = String(opHash || `revert:${now}`).toLowerCase();
  const record = {
    type: 'gas_revert',
    opHash: h,
    ts: Number(now),
    chainId: chainId != null ? Number(chainId) : null,
    session: session ? String(session).toLowerCase() : '',
    ...(namespace ? { namespace } : {}),
    gasWei: g.toString(),
    relayerGasWei: rg.toString(),
    reason: String(reason || '').slice(0, 200),
  };
  return withSpendLock(homeDir, () => {
    appendLedgerRecord(homeDir, record);
    return record;
  });
}

/**
 * Sum reverted gas burn within [now - windowMs, now].
 */
export function aggregateRevertedGas(records, { now = Date.now(), windowMs = 3600 * 1000, chainId = null, session = '' } = {}) {
  const cutoff = now - windowMs;
  const wantChain = chainId != null ? Number(chainId) : null;
  const wantSession = session ? String(session).toLowerCase() : '';
  let gasWei = 0n;
  let relayerGasWei = 0n;
  let count = 0;

  for (const rec of records || []) {
    if (!rec || rec.type !== 'gas_revert') continue;
    const ts = Number(rec.ts || 0);
    if (ts < cutoff) continue;
    if (wantChain != null && Number(rec.chainId) !== wantChain) continue;
    if (wantSession && String(rec.session || '').toLowerCase() !== wantSession) continue;
    gasWei += BigInt(rec.gasWei || 0);
    relayerGasWei += BigInt(rec.relayerGasWei || 0);
    count += 1;
  }
  return { gasWei, relayerGasWei, count };
}
