/**
 * Tamper-evident, append-only, SHA-256 hash-chained audit ledger (audit.jsonl).
 * Uses atomic POSIX lockfiles matching spend-ledger.mjs. Zero npm dependencies.
 * Never logs private keys, passphrases, or raw ECDSA signatures.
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
import { activeNamespace } from './namespace.mjs';

export const GENESIS_HASH = '0x' + '00'.repeat(32);

const LOCK_TIMEOUT_MS = 5000;
const STALE_LOCK_MS = 30_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

const FORBIDDEN_KEYS = new Set([
  'private_key',
  'privatekey',
  'passphrase',
  'password',
  'keystore_pass',
  'mnemonic',
  'seed',
  'secret',
  'signature',
  'raw_signature',
  'rawsignature',
  'enable_sig',
  'enablesig',
  'validator_sig',
  'validatorsig',
]);

const RAW_SIG_RE = /^0x[0-9a-fA-F]{130,}$/;

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

function defaultHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function auditLogPath(homeDir = defaultHome()) {
  return join(homeDir, 'audit.jsonl');
}

function auditLockPath(homeDir = defaultHome()) {
  return join(homeDir, 'audit.lock');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'bigint') return JSON.stringify(value.toString());
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    entries.push(JSON.stringify(k) + ':' + canonicalJson(value[k]));
  }
  return '{' + entries.join(',') + '}';
}

export function sanitizeAuditValue(value, keyName = '') {
  const lowerKey = String(keyName || '').toLowerCase();
  if (lowerKey && FORBIDDEN_KEYS.has(lowerKey)) return '[REDACTED]';
  if (value === null || value === undefined) return null;
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'string') {
    if (RAW_SIG_RE.test(value)) return '[REDACTED_SIGNATURE]';
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((v) => sanitizeAuditValue(v));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      if (FORBIDDEN_KEYS.has(k.toLowerCase())) continue;
      out[k] = sanitizeAuditValue(v, k);
    }
    return out;
  }
  return String(value);
}

/**
 * Acquire an atomic POSIX lockfile (O_CREAT | O_EXCL) across processes.
 */
export function withAuditLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = auditLockPath(homeDir);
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
        throw new Error(`audit ledger lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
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

export function computeEntryHash(entryWithoutHash) {
  const payload = { ...entryWithoutHash };
  delete payload.entry_hash;
  return '0x' + createHash('sha256').update(canonicalJson(payload), 'utf8').digest('hex');
}

function readTailState(logPath) {
  if (!existsSync(logPath)) return { seq: 0, prevHash: GENESIS_HASH };
  const raw = readFileSync(logPath, 'utf8');
  const lines = raw.split('\n').map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return { seq: 0, prevHash: GENESIS_HASH };
  let last;
  try {
    last = JSON.parse(lines[lines.length - 1]);
  } catch {
    throw new Error(`audit.jsonl tail line ${lines.length} is corrupt JSON — refusing to append.`);
  }
  if (!last || typeof last.seq !== 'number' || !/^0x[0-9a-f]{64}$/.test(String(last.entry_hash || ''))) {
    throw new Error(`audit.jsonl tail line ${lines.length} has invalid seq or entry_hash — refusing to append.`);
  }
  return { seq: last.seq, prevHash: last.entry_hash };
}

/**
 * Append a hash-chained event to audit.jsonl under an atomic file lock.
 */
export function appendAuditEvent(eventObj, { homeDir = defaultHome(), now } = {}) {
  if (!eventObj || typeof eventObj !== 'object') {
    throw new Error('audit event must be an object.');
  }
  const eventName = String(eventObj.event || '').trim();
  if (!eventName) throw new Error('audit event requires a non-empty event name.');

  return withAuditLock(homeDir, () => {
    const logPath = auditLogPath(homeDir);
    mkdirSync(dirname(logPath), { recursive: true });
    const { seq, prevHash } = readTailState(logPath);
    const ts = now != null ? Number(now) : eventObj.ts != null ? Number(eventObj.ts) : Date.now();

    const ns = activeNamespace(eventObj.namespace);
    const body = {
      seq: seq + 1,
      ts,
      event: eventName,
      chain_id: eventObj.chain_id != null ? Number(eventObj.chain_id) : null,
      account: eventObj.account ? String(eventObj.account).toLowerCase() : '',
      user_op_hash: eventObj.user_op_hash ? String(eventObj.user_op_hash).toLowerCase() : '',
      approval_id: eventObj.approval_id ? String(eventObj.approval_id) : '',
      tx_hash: eventObj.tx_hash ? String(eventObj.tx_hash).toLowerCase() : '',
      policy_hash: eventObj.policy_hash ? String(eventObj.policy_hash).toLowerCase() : '',
      actor: eventObj.actor ? String(eventObj.actor) : 'system',
      ...(ns ? { namespace: ns } : {}),
      decision: eventObj.decision ? String(eventObj.decision) : '',
      result: eventObj.result ? String(eventObj.result) : '',
      details: sanitizeAuditValue(eventObj.details || {}),
      prev_hash: prevHash,
    };

    const entry = {
      ...body,
      entry_hash: computeEntryHash(body),
    };

    const existed = existsSync(logPath);
    appendFileSync(logPath, canonicalJson(entry) + '\n', { mode: 0o600 });
    if (!existed) {
      try {
        chmodSync(logPath, 0o600);
      } catch {
      }
    }
    return entry;
  });
}

/**
 * Safe audit helper that records an event without breaking the caller if disk is read-only.
 */
export function recordAuditSafe(eventObj, opts = {}) {
  try {
    return appendAuditEvent(eventObj, opts);
  } catch {
    return null;
  }
}

export function readAuditLog({
  homeDir = defaultHome(),
  filePath,
  event = '',
  userOpHash = '',
  approvalId = '',
  namespace = '',
  sinceTs = null,
  untilTs = null,
  limit = null,
} = {}) {
  const p = filePath || auditLogPath(homeDir);
  if (!existsSync(p)) return [];
  const raw = readFileSync(p, 'utf8');
  const out = [];
  const wantEvent = event ? String(event).trim().toUpperCase() : '';
  const wantHash = userOpHash ? String(userOpHash).trim().toLowerCase() : '';
  const wantApr = approvalId ? String(approvalId).trim() : '';
  const wantNs = namespace ? String(namespace).trim().toLowerCase() : '';

  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let rec;
    try {
      rec = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (wantEvent && String(rec.event || '').toUpperCase() !== wantEvent) continue;
    if (wantHash && String(rec.user_op_hash || '').toLowerCase() !== wantHash) continue;
    if (wantApr && String(rec.approval_id || '') !== wantApr) continue;
    if (wantNs && String(rec.namespace || '').toLowerCase() !== wantNs) continue;
    if (sinceTs != null && Number(rec.ts || 0) < Number(sinceTs)) continue;
    if (untilTs != null && Number(rec.ts || 0) > Number(untilTs)) continue;
    out.push(rec);
  }

  if (limit != null && Number(limit) > 0 && out.length > Number(limit)) {
    return out.slice(-Number(limit));
  }
  return out;
}

/**
 * Offline integrity verifier for audit.jsonl.
 * Checks JSON validity, strict sequential seq numbers (1..N), prev_hash chaining from GENESIS_HASH,
 * and SHA-256 entry_hash recomputation over canonical JSON.
 */
export function verifyAuditChain({ homeDir = defaultHome(), filePath } = {}) {
  const p = filePath || auditLogPath(homeDir);
  if (!existsSync(p)) {
    return {
      ok: true,
      count: 0,
      headHash: GENESIS_HASH,
      firstSeq: 0,
      lastSeq: 0,
      path: p,
    };
  }
  const raw = readFileSync(p, 'utf8');
  const lines = raw.split('\n');
  let expectedSeq = 1;
  let expectedPrev = GENESIS_HASH;
  let count = 0;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    const lineNo = i + 1;
    let rec;
    try {
      rec = JSON.parse(trimmed);
    } catch {
      return {
        ok: false,
        count,
        line: lineNo,
        failedAtSeq: expectedSeq,
        error: `Line ${lineNo}: invalid JSON.`,
        path: p,
      };
    }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      return {
        ok: false,
        count,
        line: lineNo,
        failedAtSeq: expectedSeq,
        error: `Line ${lineNo}: entry must be a JSON object.`,
        path: p,
      };
    }
    if (rec.seq !== expectedSeq) {
      return {
        ok: false,
        count,
        line: lineNo,
        failedAtSeq: expectedSeq,
        error: `Line ${lineNo}: expected seq ${expectedSeq}, got ${rec.seq}.`,
        path: p,
      };
    }
    if (rec.prev_hash !== expectedPrev) {
      return {
        ok: false,
        count,
        line: lineNo,
        failedAtSeq: expectedSeq,
        error: `Line ${lineNo} (seq ${rec.seq}): prev_hash mismatch (expected ${expectedPrev}, got ${rec.prev_hash}).`,
        path: p,
      };
    }
    const wantHash = computeEntryHash(rec);
    if (rec.entry_hash !== wantHash) {
      return {
        ok: false,
        count,
        line: lineNo,
        failedAtSeq: expectedSeq,
        error: `Line ${lineNo} (seq ${rec.seq}): entry_hash mismatch — record was tampered with.`,
        path: p,
      };
    }
    expectedPrev = rec.entry_hash;
    expectedSeq += 1;
    count += 1;
  }

  return {
    ok: true,
    count,
    headHash: expectedPrev,
    firstSeq: count > 0 ? 1 : 0,
    lastSeq: count,
    path: p,
  };
}

function csvCell(v) {
  const s = v === null || v === undefined ? '' : String(v);
  if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

const CSV_COLUMNS = [
  'seq',
  'ts',
  'iso_time',
  'event',
  'chain_id',
  'account',
  'user_op_hash',
  'approval_id',
  'tx_hash',
  'policy_hash',
  'actor',
  'decision',
  'result',
  'prev_hash',
  'entry_hash',
  'details',
];

export function exportAuditLog({
  homeDir = defaultHome(),
  filePath,
  format = 'json',
  event = '',
  userOpHash = '',
  approvalId = '',
  namespace = '',
  sinceTs = null,
  untilTs = null,
  limit = null,
} = {}) {
  const fmt = String(format || 'json').trim().toLowerCase();
  if (fmt !== 'json' && fmt !== 'csv') {
    throw new Error(`Unsupported audit export format "${format}". Use "json" or "csv".`);
  }
  const entries = readAuditLog({ homeDir, filePath, event, userOpHash, approvalId, namespace, sinceTs, untilTs, limit });
  if (fmt === 'json') {
    return JSON.stringify(entries, null, 2) + '\n';
  }
  const rows = [CSV_COLUMNS.join(',')];
  for (const e of entries) {
    const iso = e.ts ? new Date(Number(e.ts)).toISOString() : '';
    const vals = [
      e.seq,
      e.ts,
      iso,
      e.event,
      e.chain_id == null ? '' : e.chain_id,
      e.account || '',
      e.user_op_hash || '',
      e.approval_id || '',
      e.tx_hash || '',
      e.policy_hash || '',
      e.actor || '',
      e.decision || '',
      e.result || '',
      e.prev_hash || '',
      e.entry_hash || '',
      e.details ? canonicalJson(e.details) : '{}',
    ];
    rows.push(vals.map(csvCell).join(','));
  }
  return rows.join('\n') + '\n';
}
