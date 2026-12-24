/**
 * Runtime anomaly monitor, persistent circuit breaker (breaker.json),
 * and non-blocking best-effort webhook alert dispatcher.
 * Uses atomic POSIX lockfiles and atomic temp-file renames. Zero npm dependencies.
 */
import { createHash } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { isAddress } from '../onchain-ui/kernel.mjs';
import { keccak256 } from './eth-crypto.mjs';
import { castKeyAddress, castSign, castVerify } from './cast-sign.mjs';
import { blacksmithHome, canonicalJson, resolvePolicyOwner } from './policy.mjs';
import { readAuditLog, recordAuditSafe, sanitizeAuditValue } from './audit.mjs';
import { aggregateRevertedGas, readLedgerRecords, resolveActiveEntries } from './spend-ledger.mjs';
import { recordBreakerEvent } from './telemetry.mjs';

export const BREAKER_STATES = Object.freeze({
  ARMED: 'ARMED',
  THROTTLED: 'THROTTLED',
  TRIPPED: 'TRIPPED',
});

const RESET_DIGEST_DOMAIN = 'blacksmith-breaker-reset-v1\n';
const LOCK_TIMEOUT_MS = 5000;
const STALE_LOCK_MS = 30_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

const DEFAULT_MONITOR_CFG = Object.freeze({
  enabled: true,
  denial_window_seconds: 300,
  throttle_policy_denials: 3,
  max_policy_denials: 5,
  sim_window_seconds: 600,
  max_sim_failures: 5,
  throttle_consecutive_reverts: 3,
  max_consecutive_reverts: 5,
  velocity_window_seconds: 60,
  throttle_ops_in_window: 8,
  max_ops_in_window: 12,
  max_native_wei_in_window: null,
  new_recipient_window_seconds: 300,
  throttle_new_recipients: 4,
  max_new_recipients: 6,
  throttle_cooldown_seconds: 60,
});

const EXTRA_SECRET_KEYS = new Set([
  'authorization',
  'api_key',
  'apikey',
  'token',
  'bearer',
  'cookie',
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
  'validator_sig',
  'key',
]);

const HEX_PRIVKEY_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_SIG_RE = /^0x[0-9a-fA-F]{130,}$/;

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

export function breakerPath(homeDir = blacksmithHome()) {
  return join(homeDir, 'breaker.json');
}

function breakerLockPath(homeDir = blacksmithHome()) {
  return join(homeDir, 'breaker.lock');
}

export function resolveMonitorConfig(policy) {
  const cfg = policy && policy.circuit_breaker && typeof policy.circuit_breaker === 'object' ? policy.circuit_breaker : {};
  return {
    ...DEFAULT_MONITOR_CFG,
    ...cfg,
  };
}

export function withBreakerLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = breakerLockPath(homeDir);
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
        throw new Error(`breaker lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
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

function defaultBreakerDoc() {
  return {
    version: 1,
    state: BREAKER_STATES.ARMED,
    reason: '',
    triggered_rule: '',
    actor: '',
    tripped_at: null,
    throttled_at: null,
    cooldown_until: null,
    reset_at: null,
    updated_at: 0,
    transition_count: 0,
    details: {},
  };
}

function readBreakerUnlocked(homeDir) {
  const p = breakerPath(homeDir);
  if (!existsSync(p)) return defaultBreakerDoc();
  const modified = Math.trunc(statSync(p).mtimeMs);
  let doc;
  try {
    doc = JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    // Fail-closed: a corrupt breaker.json is treated as TRIPPED until an owner resets it.
    return {
      ...defaultBreakerDoc(),
      state: BREAKER_STATES.TRIPPED,
      reason: 'breaker.json is corrupt — failing closed until owner reset.',
      triggered_rule: 'corrupt_breaker_state',
      tripped_at: modified,
      updated_at: modified,
    };
  }
  const st = String((doc && doc.state) || '').toUpperCase();
  if (st !== BREAKER_STATES.ARMED && st !== BREAKER_STATES.THROTTLED && st !== BREAKER_STATES.TRIPPED) {
    return {
      ...defaultBreakerDoc(),
      state: BREAKER_STATES.TRIPPED,
      reason: `breaker.json has unrecognized state "${doc && doc.state}" — failing closed until owner reset.`,
      triggered_rule: 'invalid_breaker_state',
      tripped_at: modified,
      updated_at: modified,
    };
  }
  return {
    ...defaultBreakerDoc(),
    ...doc,
    state: st,
  };
}

function writeBreakerAtomicUnlocked(homeDir, doc) {
  const p = breakerPath(homeDir);
  mkdirSync(dirname(p), { recursive: true });
  const tmp = `${p}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(tmp, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, p);
  chmodSync(p, 0o600);
  return doc;
}

export function getBreakerState({ homeDir = blacksmithHome() } = {}) {
  return withBreakerLock(homeDir, () => readBreakerUnlocked(homeDir));
}

export function breakerResetDigest(doc) {
  return keccak256(
    Buffer.from(
      RESET_DIGEST_DOMAIN +
        canonicalJson({
          state: doc.state,
          triggered_rule: doc.triggered_rule || '',
          tripped_at: doc.tripped_at ?? null,
          throttled_at: doc.throttled_at ?? null,
          transition_count: Number(doc.transition_count || 0),
        }),
      'utf8',
    ),
  );
}

/**
 * Scrub any secrets, private keys, passphrases, or raw signatures from webhook payloads.
 */
export function sanitizeWebhookPayload(value, keyName = '') {
  const lower = String(keyName || '').toLowerCase();
  if (lower && EXTRA_SECRET_KEYS.has(lower)) return '[REDACTED]';
  if (value === null || value === undefined) return null;
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'string') {
    if (HEX_SIG_RE.test(value)) return '[REDACTED_SIGNATURE]';
    if (lower && /(key|secret|pass|seed|priv|mnemonic)/i.test(lower)) return '[REDACTED]';
    if (HEX_PRIVKEY_RE.test(value) && lower && /(priv|secret|key)/i.test(lower)) return '[REDACTED]';
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((v) => sanitizeWebhookPayload(v));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      if (EXTRA_SECRET_KEYS.has(k.toLowerCase())) continue;
      out[k] = sanitizeWebhookPayload(v, k);
    }
    return out;
  }
  return String(value);
}

export function resolveAlertWebhooks(policy) {
  const urls = [];
  if (policy && policy.alerts && Array.isArray(policy.alerts.webhooks)) {
    for (const u of policy.alerts.webhooks) urls.push(u);
  }
  const envUrl = String(process.env.BLACKSMITH_ALERT_WEBHOOK_URL || '').trim();
  if (envUrl && /^https?:\/\//i.test(envUrl)) urls.push(envUrl);
  const timeoutMs = (policy && policy.alerts && policy.alerts.timeout_ms) || Number(process.env.BLACKSMITH_ALERT_TIMEOUT_MS) || 3000;
  const events = policy && policy.alerts && Array.isArray(policy.alerts.events) ? policy.alerts.events : null;
  return {
    urls: [...new Set(urls)],
    timeoutMs: Math.max(100, Number(timeoutMs) || 3000),
    events,
  };
}

/**
 * Non-blocking, best-effort webhook dispatcher with strict timeout and redaction.
 * Never throws and never blocks a circuit breaker transition.
 */
export function dispatchWebhookAlert(payload, { policy = null, urls: explicitUrls = null, timeoutMs: explicitTimeout = null, fetchFn = globalThis.fetch } = {}) {
  const cfg = resolveAlertWebhooks(policy);
  const targets = Array.isArray(explicitUrls) ? explicitUrls.filter((u) => /^https?:\/\//i.test(String(u || ''))) : cfg.urls;
  if (!targets.length || typeof fetchFn !== 'function') {
    return Promise.resolve({ sent: 0, results: [] });
  }
  const eventName = String((payload && payload.event) || 'ALERT').toUpperCase();
  if (!explicitUrls && cfg.events && !cfg.events.includes(eventName)) {
    return Promise.resolve({ sent: 0, skipped: true, results: [] });
  }

  const safeBody = JSON.stringify(
    sanitizeWebhookPayload({
      source: 'blacksmith-wallet',
      ts: Date.now(),
      ...payload,
    }),
  );
  const timeout = Math.max(100, Number(explicitTimeout || cfg.timeoutMs || 3000));

  const sends = targets.map(async (url) => {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeout);
    if (timer.unref) timer.unref();
    try {
      const res = await fetchFn(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: safeBody,
        signal: ac.signal,
      });
      return { url, ok: Boolean(res && res.ok), status: res ? Number(res.status) : 0 };
    } catch (e) {
      return { url, ok: false, error: String((e && e.message) || e) };
    } finally {
      clearTimeout(timer);
    }
  });

  return Promise.all(sends)
    .then((results) => ({ sent: results.filter((r) => r.ok).length, results }))
    .catch(() => ({ sent: 0, results: [] }));
}

/**
 * Transition breaker to THROTTLED (never downgrades TRIPPED).
 */
export function throttleBreaker({
  reason = 'Anomaly threshold reached',
  rule = 'anomaly_throttle',
  actor = 'monitor',
  cooldownSeconds = 60,
  details = {},
  policy = null,
  now = Date.now(),
  homeDir = blacksmithHome(),
  fetchFn = globalThis.fetch,
} = {}) {
  const result = withBreakerLock(homeDir, () => {
    const cur = readBreakerUnlocked(homeDir);
    if (cur.state === BREAKER_STATES.TRIPPED) {
      return { doc: cur, transitioned: false };
    }
    const cdMs = Math.max(0, Number(cooldownSeconds) || 0) * 1000;
    const prevState = cur.state;
    const next = {
      ...cur,
      state: BREAKER_STATES.THROTTLED,
      reason: String(reason || 'Anomaly threshold reached'),
      triggered_rule: String(rule || 'anomaly_throttle'),
      actor: String(actor || 'monitor'),
      throttled_at: now,
      cooldown_until: cdMs > 0 ? now + cdMs : null,
      updated_at: now,
      transition_count: Number(cur.transition_count || 0) + 1,
      details: sanitizeAuditValue(details || {}),
    };
    writeBreakerAtomicUnlocked(homeDir, next);
    recordAuditSafe(
      {
        event: 'BREAKER_THROTTLED',
        actor: next.actor,
        decision: BREAKER_STATES.THROTTLED,
        result: 'throttled',
        details: {
          from_state: prevState,
          to_state: BREAKER_STATES.THROTTLED,
          rule: next.triggered_rule,
          reason: next.reason,
          cooldown_until: next.cooldown_until,
          ...next.details,
        },
      },
      { homeDir, now },
    );
    return { doc: next, transitioned: true, prevState };
  });

  if (result.transitioned) {
    recordBreakerEvent(
      {
        state: result.doc.state,
        rule: result.doc.triggered_rule,
        reason: result.doc.reason,
        actor: result.doc.actor,
      },
      { homeDir },
    );
    void dispatchWebhookAlert(
      {
        event: 'BREAKER_THROTTLED',
        state: result.doc.state,
        from_state: result.prevState,
        rule: result.doc.triggered_rule,
        reason: result.doc.reason,
        cooldown_until: result.doc.cooldown_until,
        details: result.doc.details,
      },
      { policy, fetchFn },
    );
  }
  return result.doc;
}

/**
 * Transition breaker to TRIPPED (fail-closed hard lockdown).
 */
export function tripBreaker({
  reason = 'Circuit breaker tripped',
  rule = 'manual_trip',
  actor = 'monitor',
  details = {},
  policy = null,
  now = Date.now(),
  homeDir = blacksmithHome(),
  fetchFn = globalThis.fetch,
} = {}) {
  const result = withBreakerLock(homeDir, () => {
    const cur = readBreakerUnlocked(homeDir);
    const prevState = cur.state;
    const alreadyTrippedSame =
      cur.state === BREAKER_STATES.TRIPPED &&
      cur.triggered_rule === String(rule || 'manual_trip') &&
      cur.reason === String(reason || 'Circuit breaker tripped');
    if (alreadyTrippedSame) {
      return { doc: cur, transitioned: false, prevState };
    }
    const next = {
      ...cur,
      state: BREAKER_STATES.TRIPPED,
      reason: String(reason || 'Circuit breaker tripped'),
      triggered_rule: String(rule || 'manual_trip'),
      actor: String(actor || 'monitor'),
      tripped_at: cur.tripped_at || now,
      cooldown_until: null,
      updated_at: now,
      transition_count: Number(cur.transition_count || 0) + 1,
      details: sanitizeAuditValue(details || {}),
    };
    writeBreakerAtomicUnlocked(homeDir, next);
    recordAuditSafe(
      {
        event: 'BREAKER_TRIPPED',
        actor: next.actor,
        decision: BREAKER_STATES.TRIPPED,
        result: 'tripped',
        details: {
          from_state: prevState,
          to_state: BREAKER_STATES.TRIPPED,
          rule: next.triggered_rule,
          reason: next.reason,
          ...next.details,
        },
      },
      { homeDir, now },
    );
    return { doc: next, transitioned: true, prevState };
  });

  if (result.transitioned) {
    recordBreakerEvent(
      {
        state: result.doc.state,
        rule: result.doc.triggered_rule,
        reason: result.doc.reason,
        actor: result.doc.actor,
      },
      { homeDir },
    );
    void dispatchWebhookAlert(
      {
        event: 'BREAKER_TRIPPED',
        state: result.doc.state,
        from_state: result.prevState,
        rule: result.doc.triggered_rule,
        reason: result.doc.reason,
        details: result.doc.details,
      },
      { policy, fetchFn },
    );
  }
  return result.doc;
}

/**
 * Owner-only reset / re-arm of a THROTTLED or TRIPPED circuit breaker back to ARMED.
 * Requires verified owner keystore signature, explicit owner ECDSA signature, or verified co-signer hook.
 */
export async function resetBreaker({
  approver = '',
  expectedOwner = '',
  signature = '',
  keystoreFile = '',
  passwordFile = '',
  cosigner = null,
  note = '',
  policy = null,
  now = Date.now(),
  homeDir = blacksmithHome(),
  fetchFn = globalThis.fetch,
} = {}) {
  const snapshot = getBreakerState({ homeDir });
  if (snapshot.state === BREAKER_STATES.ARMED) {
    return snapshot;
  }

  const digest = breakerResetDigest(snapshot);
  const ownerExpected = resolvePolicyOwner(expectedOwner);

  let verifiedBy = '';
  let method = '';
  let sigSha256 = '';

  if (typeof cosigner === 'function') {
    const res = await cosigner({ digest, state: snapshot });
    if (!res || typeof res !== 'object') {
      throw new Error('breaker reset: co-signer hook returned an invalid response.');
    }
    const signerAddr = String(res.signer || approver || '').trim().toLowerCase();
    if (!signerAddr) throw new Error('breaker reset: co-signer hook did not return a signer identifier.');
    if (res.signature) {
      if (!isAddress(signerAddr)) throw new Error(`breaker reset: invalid co-signer address "${signerAddr}".`);
      if (ownerExpected && signerAddr !== ownerExpected) {
        throw new Error(`breaker reset: co-signer ${signerAddr} does not match expected owner ${ownerExpected}.`);
      }
      if (!castVerify(signerAddr, digest, res.signature, { personal: true })) {
        throw new Error('breaker reset: co-signer ECDSA signature verification failed.');
      }
      sigSha256 = '0x' + createHash('sha256').update(res.signature, 'utf8').digest('hex');
      verifiedBy = signerAddr;
      method = String(res.method || 'cosigner-ecdsa');
    } else if (res.verified === true) {
      if (ownerExpected && isAddress(signerAddr) && signerAddr !== ownerExpected) {
        throw new Error(`breaker reset: co-signer ${signerAddr} does not match expected owner ${ownerExpected}.`);
      }
      verifiedBy = signerAddr;
      method = String(res.method || 'cosigner-hook');
    } else {
      throw new Error('breaker reset: co-signer hook must provide a valid signature or verified: true.');
    }
  } else if (keystoreFile && passwordFile) {
    const signerAddr = castKeyAddress(keystoreFile, passwordFile).toLowerCase();
    if (ownerExpected && signerAddr !== ownerExpected) {
      throw new Error(`breaker reset: keystore address ${signerAddr} does not match expected owner ${ownerExpected}.`);
    }
    const sig = castSign(keystoreFile, passwordFile, digest, { personal: true });
    if (!castVerify(signerAddr, digest, sig, { personal: true })) {
      throw new Error('breaker reset: owner keystore signature self-check failed.');
    }
    sigSha256 = '0x' + createHash('sha256').update(sig, 'utf8').digest('hex');
    verifiedBy = signerAddr;
    method = 'owner-keystore';
  } else if (signature) {
    const signerAddr = String(approver || ownerExpected || '').trim().toLowerCase();
    if (!isAddress(signerAddr)) {
      throw new Error('breaker reset: verifying a signature requires a valid approver or owner address.');
    }
    if (ownerExpected && signerAddr !== ownerExpected) {
      throw new Error(`breaker reset: approver ${signerAddr} does not match expected owner ${ownerExpected}.`);
    }
    if (!castVerify(signerAddr, digest, signature, { personal: true })) {
      throw new Error('breaker reset: owner ECDSA signature verification failed.');
    }
    sigSha256 = '0x' + createHash('sha256').update(signature, 'utf8').digest('hex');
    verifiedBy = signerAddr;
    method = 'owner-signature';
  } else {
    throw new Error(
      'breaker reset: owner-only reset requires an owner keystore, verified owner ECDSA signature, or co-signer hook.',
    );
  }

  const next = withBreakerLock(homeDir, () => {
    const cur = readBreakerUnlocked(homeDir);
    if (breakerResetDigest(cur) !== digest) {
      throw new Error('breaker reset: state changed during authorization. Request a fresh reset.');
    }
    const prevState = cur.state;
    const armed = {
      ...cur,
      state: BREAKER_STATES.ARMED,
      reason: '',
      triggered_rule: '',
      actor: `owner:${verifiedBy}`,
      tripped_at: null,
      throttled_at: null,
      cooldown_until: null,
      reset_at: now,
      updated_at: now,
      transition_count: Number(cur.transition_count || 0) + 1,
      details: {
        reset_by: verifiedBy,
        method,
        note: String(note || ''),
        signature_sha256: sigSha256,
      },
    };
    writeBreakerAtomicUnlocked(homeDir, armed);
    recordBreakerEvent(
      {
        state: BREAKER_STATES.ARMED,
        rule: 'owner_reset',
        reason: String(note || 'owner reset'),
        actor: `owner:${verifiedBy}`,
      },
      { homeDir },
    );
    recordAuditSafe(
      {
        event: 'BREAKER_RESET',
        actor: `owner:${verifiedBy}`,
        decision: BREAKER_STATES.ARMED,
        result: 'armed',
        details: {
          from_state: prevState,
          to_state: BREAKER_STATES.ARMED,
          method,
          digest,
          signature_sha256: sigSha256,
          note: String(note || ''),
        },
      },
      { homeDir, now },
    );
    return armed;
  });

  void dispatchWebhookAlert(
    {
      event: 'BREAKER_RESET',
      state: next.state,
      reset_by: verifiedBy,
      method,
      note: String(note || ''),
    },
    { policy, fetchFn },
  );
  return next;
}

/**
 * Gate sign_userop and submit_userop on the persistent circuit breaker state.
 * - TRIPPED: fail-closed hard block.
 * - THROTTLED: enforces active cooldown; once cooldown passes (or is 0), escalates to HITL APPROVE.
 * - ARMED: allow normal policy evaluation.
 */
export function checkBreakerGate({ now = Date.now(), homeDir = blacksmithHome(), stage = 'sign', actor = 'system', account = '', chainId = null, userOpHash = '' } = {}) {
  const doc = getBreakerState({ homeDir });
  if (doc.state === BREAKER_STATES.TRIPPED) {
    recordAuditSafe(
      {
        event: 'BREAKER_BLOCKED',
        chain_id: chainId,
        account,
        user_op_hash: userOpHash,
        actor,
        decision: 'DENY',
        result: 'blocked_tripped',
        details: {
          stage,
          rule: doc.triggered_rule,
          reason: doc.reason,
        },
      },
      { homeDir, now },
    );
    return {
      allowed: false,
      escalateToApprove: false,
      state: doc.state,
      breaker: doc,
      error: `circuit breaker TRIPPED (${doc.triggered_rule || 'locked'}: ${doc.reason || 'manual lock'}). All signing and submission are blocked until owner reset.`,
    };
  }

  if (doc.state === BREAKER_STATES.THROTTLED) {
    const cd = Number(doc.cooldown_until || 0);
    if (cd > 0 && now < cd) {
      const waitSec = Math.max(1, Math.ceil((cd - now) / 1000));
      recordAuditSafe(
        {
          event: 'BREAKER_BLOCKED',
          chain_id: chainId,
          account,
          user_op_hash: userOpHash,
          actor,
          decision: 'THROTTLED',
          result: 'blocked_cooldown',
          details: {
            stage,
            rule: doc.triggered_rule,
            reason: doc.reason,
            wait_seconds: waitSec,
          },
        },
        { homeDir, now },
      );
      return {
        allowed: false,
        escalateToApprove: false,
        state: doc.state,
        breaker: doc,
        error: `circuit breaker THROTTLED (${doc.triggered_rule}: ${doc.reason}). Cooldown active — retry in ${waitSec}s or have the owner reset the breaker.`,
      };
    }
    return {
      allowed: true,
      escalateToApprove: true,
      state: doc.state,
      breaker: doc,
      trigger: `circuit breaker THROTTLED (${doc.triggered_rule || 'anomaly'}: ${doc.reason || 'degraded mode'})`,
      error: '',
    };
  }

  return {
    allowed: true,
    escalateToApprove: false,
    state: doc.state,
    breaker: doc,
    trigger: '',
    error: '',
  };
}

/**
 * Scan audit.jsonl and spend.jsonl for runtime anomalies since the last breaker reset
 * and automatically transition ARMED -> THROTTLED -> TRIPPED when thresholds are breached.
 */
export function evaluateAnomalies({
  policy = null,
  now = Date.now(),
  homeDir = blacksmithHome(),
  fetchFn = globalThis.fetch,
} = {}) {
  const cfg = resolveMonitorConfig(policy);
  const cur = getBreakerState({ homeDir });
  if (!cfg.enabled) return { state: cur.state, breaker: cur, findings: [] };
  if (cur.state === BREAKER_STATES.TRIPPED) return { state: cur.state, breaker: cur, findings: [] };

  const floorTs = Number(cur.reset_at || 0);
  const auditEntries = readAuditLog({ homeDir, sinceTs: floorTs > 0 ? floorTs : null });
  const findings = [];

  // 0. Revoked-key tombstone replay attempt — immediate TRIPPED fail-closed lockdown.
  const tombstoneHits = auditEntries.filter(
    (e) => Number(e.ts || 0) >= floorTs && e.event === 'TOMBSTONE_VIOLATION',
  );
  if (tombstoneHits.length > 0) {
    findings.push({
      severity: BREAKER_STATES.TRIPPED,
      rule: 'tombstone_replay_attempt',
      reason: `Detected ${tombstoneHits.length} attempt(s) to reuse or sign with a revoked/tombstoned session key`,
      metrics: { count: tombstoneHits.length },
    });
  }

  // 1. Repeated policy denials in sliding window.
  const denialCutoff = Math.max(floorTs, now - cfg.denial_window_seconds * 1000);
  const denialCount = auditEntries.filter(
    (e) =>
      Number(e.ts || 0) >= denialCutoff &&
      (e.event === 'SIGN_DENY' || e.event === 'SUBMIT_DENY'),
  ).length;
  if (denialCount >= cfg.max_policy_denials) {
    findings.push({
      severity: BREAKER_STATES.TRIPPED,
      rule: 'repeated_policy_denials',
      reason: `${denialCount} policy denials in ${cfg.denial_window_seconds}s (limit ${cfg.max_policy_denials})`,
      metrics: { denialCount, windowSeconds: cfg.denial_window_seconds },
    });
  } else if (denialCount >= cfg.throttle_policy_denials) {
    findings.push({
      severity: BREAKER_STATES.THROTTLED,
      rule: 'repeated_policy_denials',
      reason: `${denialCount} policy denials in ${cfg.denial_window_seconds}s (throttle threshold ${cfg.throttle_policy_denials})`,
      metrics: { denialCount, windowSeconds: cfg.denial_window_seconds },
    });
  }

  // 2. Repeated simulation failures / consecutive reverts.
  const simCutoff = Math.max(floorTs, now - cfg.sim_window_seconds * 1000);
  const simEvents = auditEntries.filter(
    (e) =>
      Number(e.ts || 0) >= simCutoff &&
      (e.event === 'SIMULATION' || e.event === 'SUBMIT_DRY_RUN'),
  );
  const simFailCount = simEvents.filter((e) => e.decision === 'FAIL' || e.result === 'reverted' || e.result === 'failed').length;
  let consecutiveReverts = 0;
  for (let i = simEvents.length - 1; i >= 0; i--) {
    const e = simEvents[i];
    if (e.decision === 'FAIL' || e.result === 'reverted' || e.result === 'failed') {
      consecutiveReverts += 1;
    } else {
      break;
    }
  }
  if (consecutiveReverts >= cfg.max_consecutive_reverts) {
    findings.push({
      severity: BREAKER_STATES.TRIPPED,
      rule: 'consecutive_reverts',
      reason: `${consecutiveReverts} consecutive simulation reverts/failures (limit ${cfg.max_consecutive_reverts})`,
      metrics: { consecutiveReverts },
    });
  } else if (simFailCount >= cfg.max_sim_failures) {
    findings.push({
      severity: BREAKER_STATES.TRIPPED,
      rule: 'repeated_simulation_failures',
      reason: `${simFailCount} simulation failures in ${cfg.sim_window_seconds}s (limit ${cfg.max_sim_failures})`,
      metrics: { simFailCount, windowSeconds: cfg.sim_window_seconds },
    });
  } else if (consecutiveReverts >= cfg.throttle_consecutive_reverts) {
    findings.push({
      severity: BREAKER_STATES.THROTTLED,
      rule: 'consecutive_reverts',
      reason: `${consecutiveReverts} consecutive simulation reverts/failures`,
      metrics: { consecutiveReverts },
    });
  }

  // 3 & 4. Spend ledger velocity spikes, reverted gas burn, & new-recipient bursts.
  const ledgerRecords = readLedgerRecords(homeDir);
  if (ledgerRecords.length) {
    const revCap = policy && policy.gas_limits && policy.gas_limits.max_reverted_gas_wei_per_hour;
    if (revCap != null) {
      const rev1h = aggregateRevertedGas(ledgerRecords, { now, windowMs: 3600 * 1000 });
      if (rev1h.gasWei > 0n && rev1h.gasWei >= revCap) {
        findings.push({
          severity: BREAKER_STATES.TRIPPED,
          rule: 'reverted_gas_burn_exceeded',
          reason: `1h reverted gas burn ${rev1h.gasWei} wei reached cap ${revCap} wei`,
          metrics: { revertedGasWei: rev1h.gasWei.toString(), count: rev1h.count },
        });
      }
    }

    const { active } = resolveActiveEntries(ledgerRecords, { now });

    // Velocity spike: op count and optional native wei volume in velocity window.
    const velCutoff = Math.max(floorTs, now - cfg.velocity_window_seconds * 1000);
    const recentOps = active.filter((r) => Number(r.ts || 0) >= velCutoff);
    let recentNative = 0n;
    for (const r of recentOps) recentNative += BigInt(r.native || 0);

    if (recentOps.length >= cfg.max_ops_in_window) {
      findings.push({
        severity: BREAKER_STATES.TRIPPED,
        rule: 'velocity_spike_ops',
        reason: `${recentOps.length} ops in ${cfg.velocity_window_seconds}s (limit ${cfg.max_ops_in_window})`,
        metrics: { opCount: recentOps.length, windowSeconds: cfg.velocity_window_seconds },
      });
    } else if (cfg.max_native_wei_in_window != null && recentNative > cfg.max_native_wei_in_window) {
      findings.push({
        severity: BREAKER_STATES.TRIPPED,
        rule: 'velocity_spike_native',
        reason: `native outflow ${recentNative} wei in ${cfg.velocity_window_seconds}s exceeds ${cfg.max_native_wei_in_window} wei`,
        metrics: { nativeWei: recentNative.toString(), windowSeconds: cfg.velocity_window_seconds },
      });
    } else if (recentOps.length >= cfg.throttle_ops_in_window) {
      findings.push({
        severity: BREAKER_STATES.THROTTLED,
        rule: 'velocity_spike_ops',
        reason: `${recentOps.length} ops in ${cfg.velocity_window_seconds}s (throttle threshold ${cfg.throttle_ops_in_window})`,
        metrics: { opCount: recentOps.length, windowSeconds: cfg.velocity_window_seconds },
      });
    }

    // New-recipient burst: recipients seen for the first time inside the window.
    const nrCutoff = Math.max(floorTs, now - cfg.new_recipient_window_seconds * 1000);
    const priorRecipients = new Set();
    const recentNewRecipients = new Set();
    for (const r of active) {
      const ts = Number(r.ts || 0);
      const recips = Object.keys(r.byRecipient || {}).map((a) => a.toLowerCase());
      if (ts < nrCutoff) {
        for (const a of recips) priorRecipients.add(a);
      } else {
        for (const a of recips) {
          if (!priorRecipients.has(a)) recentNewRecipients.add(a);
        }
      }
    }
    if (recentNewRecipients.size >= cfg.max_new_recipients) {
      findings.push({
        severity: BREAKER_STATES.TRIPPED,
        rule: 'new_recipient_burst',
        reason: `${recentNewRecipients.size} new recipients in ${cfg.new_recipient_window_seconds}s (limit ${cfg.max_new_recipients})`,
        metrics: { newRecipientCount: recentNewRecipients.size, windowSeconds: cfg.new_recipient_window_seconds },
      });
    } else if (recentNewRecipients.size >= cfg.throttle_new_recipients) {
      findings.push({
        severity: BREAKER_STATES.THROTTLED,
        rule: 'new_recipient_burst',
        reason: `${recentNewRecipients.size} new recipients in ${cfg.new_recipient_window_seconds}s (throttle threshold ${cfg.throttle_new_recipients})`,
        metrics: { newRecipientCount: recentNewRecipients.size, windowSeconds: cfg.new_recipient_window_seconds },
      });
    }
  }

  const tripFinding = findings.find((f) => f.severity === BREAKER_STATES.TRIPPED);
  if (tripFinding) {
    const doc = tripBreaker({
      reason: tripFinding.reason,
      rule: tripFinding.rule,
      actor: 'monitor',
      details: tripFinding.metrics,
      policy,
      now,
      homeDir,
      fetchFn,
    });
    return { state: doc.state, breaker: doc, findings };
  }

  const throttleFinding = findings.find((f) => f.severity === BREAKER_STATES.THROTTLED);
  if (throttleFinding && cur.state === BREAKER_STATES.ARMED) {
    const doc = throttleBreaker({
      reason: throttleFinding.reason,
      rule: throttleFinding.rule,
      actor: 'monitor',
      cooldownSeconds: cfg.throttle_cooldown_seconds,
      details: throttleFinding.metrics,
      policy,
      now,
      homeDir,
      fetchFn,
    });
    return { state: doc.state, breaker: doc, findings };
  }

  return { state: cur.state, breaker: cur, findings };
}
