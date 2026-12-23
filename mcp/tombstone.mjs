/**
 * Append-only, POSIX-locked, SHA-256 hash-chained revoked-key tombstone registry
 * (`tombstones.jsonl`) with monotonic epoch-based bulk invalidation.
 * Once a session key is tombstoned or its epoch is surpassed, it can NEVER be
 * re-imported, unlocked, enabled, or used to sign — even if backup files are restored.
 * Zero npm dependencies.
 */
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { isAddress } from '../onchain-ui/kernel.mjs';
import { GENESIS_HASH, canonicalJson, recordAuditSafe } from './audit.mjs';
import { activeNamespace } from './namespace.mjs';

const LOCK_TIMEOUT_MS = 5000;
const STALE_LOCK_MS = 30_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

function defaultHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function tombstonesPath(homeDir = defaultHome()) {
  return join(homeDir, 'tombstones.jsonl');
}

function tombstonesLockPath(homeDir = defaultHome()) {
  return join(homeDir, 'tombstones.lock');
}

function normAddr(addr, label, required = false) {
  const s = String(addr || '').trim();
  if (!s) {
    if (required) throw new Error(`tombstone: valid ${label} address is required.`);
    return '';
  }
  if (!isAddress(s)) throw new Error(`tombstone: invalid ${label} address "${addr}".`);
  return s.toLowerCase();
}

function hashRecord(body) {
  return '0x' + createHash('sha256').update(canonicalJson(body), 'utf8').digest('hex');
}

/**
 * Acquire an atomic POSIX lockfile (O_CREAT | O_EXCL) across processes.
 */
export function withTombstoneLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = tombstonesLockPath(homeDir);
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
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > STALE_LOCK_MS) {
          try {
            unlinkSync(lockPath);
          } catch {
          }
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`tombstone lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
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

function readRawUnlocked(homeDir) {
  const p = tombstonesPath(homeDir);
  if (!existsSync(p)) return { ok: true, records: [], headHash: GENESIS_HASH, error: '' };
  const raw = readFileSync(p, 'utf8');
  const lines = raw.split('\n').filter((l) => l.trim().length > 0);
  const records = [];
  let prevHash = GENESIS_HASH;

  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `tombstones.jsonl line ${i + 1} is not valid JSON (corrupted or tampered).`,
      };
    }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `tombstones.jsonl line ${i + 1} is not a JSON object.`,
      };
    }
    const expectedSeq = i + 1;
    if (Number(rec.seq) !== expectedSeq) {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `tombstones.jsonl sequence mismatch at line ${i + 1}: expected ${expectedSeq}, got ${rec.seq}.`,
      };
    }
    if (rec.prev_hash !== prevHash) {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `tombstones.jsonl hash chain broken at seq ${expectedSeq}.`,
      };
    }
    const { hash, ...body } = rec;
    const computed = hashRecord(body);
    if (hash !== computed) {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `tombstones.jsonl hash mismatch at seq ${expectedSeq} (tampering detected).`,
      };
    }
    records.push(rec);
    prevHash = hash;
  }

  return { ok: true, records, headHash: prevHash, error: '' };
}

function summarizeUnlocked(records) {
  let globalEpoch = 0;
  const accountEpochs = {};
  const keys = new Map();

  for (const r of records) {
    if (r.type === 'epoch_bump') {
      const ep = Number(r.epoch || 0);
      if (r.account) {
        accountEpochs[r.account] = Math.max(accountEpochs[r.account] || 0, ep);
      } else {
        globalEpoch = Math.max(globalEpoch, ep);
      }
    } else if (r.type === 'key_revoked' && r.address) {
      if (!keys.has(r.address)) {
        keys.set(r.address, r);
      }
      if (r.epoch != null && Number(r.epoch) > 0) {
        const ep = Number(r.epoch);
        if (r.account) {
          accountEpochs[r.account] = Math.max(accountEpochs[r.account] || 0, ep);
        } else {
          globalEpoch = Math.max(globalEpoch, ep);
        }
      }
    }
  }

  return { globalEpoch, accountEpochs, keys };
}

function appendUnlocked(homeDir, fields, now) {
  const state = readRawUnlocked(homeDir);
  if (!state.ok) {
    throw new Error(`tombstone: refusing to append to corrupted registry — ${state.error}`);
  }
  const seq = state.records.length + 1;
  const body = {
    seq,
    ts: Number(now),
    prev_hash: state.headHash,
    ...fields,
  };
  const hash = hashRecord(body);
  const full = { ...body, hash };
  const p = tombstonesPath(homeDir);
  mkdirSync(dirname(p), { recursive: true });
  const existed = existsSync(p);
  appendFileSync(p, JSON.stringify(full) + '\n', { mode: 0o600 });
  if (!existed) {
    try {
      chmodSync(p, 0o600);
    } catch {
    }
  }
  return full;
}

export function verifyTombstoneChain({ homeDir = defaultHome() } = {}) {
  return withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    return {
      ok: state.ok,
      count: state.records.length,
      headHash: state.headHash,
      error: state.error,
    };
  });
}

export function readTombstoneRecords({ homeDir = defaultHome(), verify = true } = {}) {
  return withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (verify && !state.ok) {
      throw new Error(`tombstone registry integrity failure (fail-closed): ${state.error}`);
    }
    return state.records;
  });
}

export function getRevocationEpoch({ account = '', homeDir = defaultHome() } = {}) {
  const aa = normAddr(account, 'account', false);
  return withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (!state.ok) {
      throw new Error(`tombstone registry integrity failure (fail-closed): ${state.error}`);
    }
    const { globalEpoch, accountEpochs } = summarizeUnlocked(state.records);
    if (aa && accountEpochs[aa] != null) {
      return Math.max(globalEpoch, accountEpochs[aa]);
    }
    return globalEpoch;
  });
}

export function isKeyTombstoned(address, { homeDir = defaultHome() } = {}) {
  const addr = normAddr(address, 'session key', true);
  return withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (!state.ok) {
      throw new Error(`tombstone registry integrity failure (fail-closed): ${state.error}`);
    }
    const { keys } = summarizeUnlocked(state.records);
    return keys.get(addr) || null;
  });
}

/**
 * Fail-closed check ensuring a session key is neither tombstoned nor issued
 * under a revoked epoch. Throws a descriptive error on any violation.
 */
export function assertKeyNotRevoked(
  address,
  { sessionEpoch = null, account = '', homeDir = defaultHome() } = {},
) {
  const addr = normAddr(address, 'session key', true);
  const aa = normAddr(account, 'account', false);

  return withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (!state.ok) {
      throw new Error(`tombstone registry integrity failure (fail-closed): ${state.error}`);
    }
    const { globalEpoch, accountEpochs, keys } = summarizeUnlocked(state.records);
    const tomb = keys.get(addr);
    if (tomb) {
      throw new Error(
        `tombstone: session key ${addr} was permanently revoked (seq ${tomb.seq}, reason: ${tomb.reason || 'revoked'}) and can never be re-imported, unlocked, or used for signing.`,
      );
    }
    const currentEpoch = aa && accountEpochs[aa] != null ? Math.max(globalEpoch, accountEpochs[aa]) : globalEpoch;
    if (currentEpoch > 0) {
      const keyEpoch = sessionEpoch == null ? 0 : Number(sessionEpoch);
      if (!Number.isInteger(keyEpoch) || keyEpoch < currentEpoch) {
        throw new Error(
          `tombstone: session key ${addr} belongs to invalidated epoch ${keyEpoch} (current revocation epoch is ${currentEpoch}). Create a fresh session key.`,
        );
      }
    }
    return { ok: true, currentEpoch };
  });
}

/**
 * Permanently tombstone a revoked session key in tombstones.jsonl.
 * Idempotent for the key set (re-revoking records an audit entry without erasing prior records).
 */
export function recordTombstone({
  address,
  account = '',
  namespace = '',
  reason = 'manual_revoke',
  actor = 'operator',
  txHash = '',
  epoch = null,
  homeDir = defaultHome(),
  now = Date.now(),
} = {}) {
  const addr = normAddr(address, 'session key', true);
  const aa = normAddr(account, 'account', false);
  const ns = activeNamespace(namespace) || 'default';
  const cleanTx = String(txHash || '').trim().toLowerCase();

  const rec = withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (!state.ok) {
      throw new Error(`tombstone registry integrity failure (fail-closed): ${state.error}`);
    }
    const { keys } = summarizeUnlocked(state.records);
    if (keys.has(addr)) {
      return keys.get(addr);
    }
    const fields = {
      type: 'key_revoked',
      address: addr,
      account: aa,
      namespace: ns,
      reason: String(reason || 'manual_revoke'),
      actor: String(actor || 'operator'),
      ...(epoch != null && Number.isInteger(Number(epoch)) && Number(epoch) >= 0 ? { epoch: Number(epoch) } : {}),
      ...(cleanTx ? { tx_hash: cleanTx } : {}),
    };
    return appendUnlocked(homeDir, fields, now);
  });

  recordAuditSafe(
    {
      event: 'SESSION_TOMBSTONED',
      account: aa,
      tx_hash: cleanTx,
      actor: String(actor || 'operator'),
      namespace: ns === 'default' ? '' : ns,
      decision: 'REVOKED',
      result: 'tombstoned',
      details: {
        session: addr,
        reason: String(reason || 'manual_revoke'),
        tombstone_seq: rec.seq,
      },
    },
    { homeDir, now },
  );

  return rec;
}

/**
 * Increment the monotonic local revocation epoch so every session key issued
 * before this bump (including keys from restored backups) is immediately invalid.
 */
export function bumpRevocationEpoch({
  account = '',
  namespace = '',
  reason = 'epoch_revocation',
  actor = 'operator',
  txHash = '',
  epoch = null,
  homeDir = defaultHome(),
  now = Date.now(),
} = {}) {
  const aa = normAddr(account, 'account', false);
  const ns = activeNamespace(namespace) || 'default';
  const cleanTx = String(txHash || '').trim().toLowerCase();

  const rec = withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (!state.ok) {
      throw new Error(`tombstone registry integrity failure (fail-closed): ${state.error}`);
    }
    const { globalEpoch, accountEpochs } = summarizeUnlocked(state.records);
    const cur = aa && accountEpochs[aa] != null ? Math.max(globalEpoch, accountEpochs[aa]) : globalEpoch;
    const targetEpoch = epoch != null ? Number(epoch) : cur + 1;
    if (!Number.isInteger(targetEpoch) || targetEpoch <= cur) {
      throw new Error(`tombstone: new epoch (${targetEpoch}) must be strictly greater than current epoch (${cur}).`);
    }
    const fields = {
      type: 'epoch_bump',
      address: '',
      account: aa,
      namespace: ns,
      reason: String(reason || 'epoch_revocation'),
      actor: String(actor || 'operator'),
      epoch: targetEpoch,
      ...(cleanTx ? { tx_hash: cleanTx } : {}),
    };
    return appendUnlocked(homeDir, fields, now);
  });

  recordAuditSafe(
    {
      event: 'EPOCH_BUMPED',
      account: aa,
      tx_hash: cleanTx,
      actor: String(actor || 'operator'),
      namespace: ns === 'default' ? '' : ns,
      decision: 'REVOKED',
      result: 'epoch_bumped',
      details: {
        epoch: rec.epoch,
        reason: String(reason || 'epoch_revocation'),
        tombstone_seq: rec.seq,
      },
    },
    { homeDir, now },
  );

  return rec;
}

export function listTombstones({ homeDir = defaultHome() } = {}) {
  return withTombstoneLock(homeDir, () => {
    const state = readRawUnlocked(homeDir);
    if (!state.ok) {
      return {
        ok: false,
        count: state.records.length,
        headHash: state.headHash,
        globalEpoch: 0,
        accountEpochs: {},
        keys: [],
        error: state.error,
      };
    }
    const { globalEpoch, accountEpochs, keys } = summarizeUnlocked(state.records);
    return {
      ok: true,
      count: state.records.length,
      headHash: state.headHash,
      globalEpoch,
      accountEpochs,
      keys: [...keys.values()].map((r) => ({
        address: r.address,
        account: r.account || '',
        namespace: r.namespace || 'default',
        reason: r.reason || '',
        actor: r.actor || '',
        ts: r.ts,
        seq: r.seq,
        ...(r.tx_hash ? { tx_hash: r.tx_hash } : {}),
      })),
      error: '',
    };
  });
}
