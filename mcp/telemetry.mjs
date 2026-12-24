/**
 * Structured OpenTelemetry-compatible JSONL telemetry, spans, and metrics
 * (`telemetry.jsonl`, mode 0600) with strict secret redaction.
 * Zero runtime npm dependencies.
 */
import { randomBytes } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export const OTLP_SCHEMA_VERSION = 'otlp/v1';
const SERVICE_RESOURCE = Object.freeze({
  'service.name': 'blacksmith-wallet-mcp',
  'service.version': '2.0.0',
});

const SECRET_KEY_EXACT = new Set([
  'authorization',
  'api_key',
  'apikey',
  'token',
  'auth',
  'auth_token',
  'bearer',
  'cookie',
  'set-cookie',
  'private_key',
  'privatekey',
  'privkey',
  'passphrase',
  'password',
  'keystore_pass',
  'keystore_password',
  'mnemonic',
  'seed',
  'seed_phrase',
  'secret',
  'signature',
  'raw_signature',
  'rawsignature',
  'enable_sig',
  'validator_sig',
  'ciphertext',
  'kdfparams',
  'mac',
  'alchemy',
  'alchemy_key',
  'alchemy_api_key',
  'rpc_key',
]);

const SECRET_KEY_SUBSTR_RE =
  /(secret|pass(word|phrase)?|priv(ate)?_?key|mnemonic|seed|bearer|cookie|api_?key|auth_?token|ciphertext|signature)/i;

const HEX_SIG_RE = /^0x[0-9a-fA-F]{130,}$/;
const HEX_64_RE = /^0x[0-9a-fA-F]{64}$/;
const INLINE_BEARER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const INLINE_TOKEN_RE = /\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g;
const URL_V2_KEY_RE = /(https?:\/\/[^/\s]+\/v\d+\/)([A-Za-z0-9_-]{12,})/gi;
const URL_QUERY_SECRET_RE = /([?&](?:api_?key|apikey|token|key|secret|auth)=)([^&\s]+)/gi;
const MAX_DEPTH = 8;
const MAX_LATENCY_SAMPLES = 512;

function defaultHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function telemetryPath(homeDir = defaultHome()) {
  return join(homeDir, 'telemetry.jsonl');
}

function nowNs(ms = Date.now()) {
  return (BigInt(Math.trunc(ms)) * 1_000_000n).toString();
}

function randHex(bytes) {
  return randomBytes(bytes).toString('hex');
}

/**
 * Recursively redact secrets, credentials, private keys, signatures, and URL API keys
 * from any telemetry attribute value.
 */
export function redactTelemetryValue(value, keyName = '', depth = 0, seen = new WeakSet()) {
  const lower = String(keyName || '').trim().toLowerCase();
  if (lower && (SECRET_KEY_EXACT.has(lower) || SECRET_KEY_SUBSTR_RE.test(lower))) {
    return '[REDACTED]';
  }
  if (value === null || value === undefined) return null;
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value);
  if (typeof value === 'string') {
    if (HEX_SIG_RE.test(value)) return '[REDACTED_SIGNATURE]';
    if (HEX_64_RE.test(value) && lower && /(key|priv|secret|seed)/i.test(lower)) {
      return '[REDACTED]';
    }
    let s = value;
    s = s.replace(INLINE_BEARER_RE, '$1 [REDACTED]');
    s = s.replace(INLINE_TOKEN_RE, '[REDACTED_TOKEN]');
    s = s.replace(URL_V2_KEY_RE, '$1[REDACTED]');
    s = s.replace(URL_QUERY_SECRET_RE, '$1[REDACTED]');
    return s;
  }
  if (depth >= MAX_DEPTH) return '[TRUNCATED]';
  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    if (Array.isArray(value)) {
      return value.map((v) => redactTelemetryValue(v, '', depth + 1, seen));
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      out[k] = redactTelemetryValue(v, k, depth + 1, seen);
    }
    return out;
  }
  return String(value);
}

export function redactAttributes(attrs = {}) {
  if (!attrs || typeof attrs !== 'object' || Array.isArray(attrs)) return {};
  const out = {};
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined) continue;
    out[k] = redactTelemetryValue(v, k, 0, new WeakSet());
  }
  return out;
}

// --- In-memory metrics store ---

function createEmptyMetricsState() {
  return {
    policyDecisions: { allow: 0, approve: 0, deny: 0 },
    simulationOutcomes: { pass: 0, fail: 0, revert: 0 },
    breakerTrips: 0,
    breakerByRule: {},
    gasSpentWeiTotal: 0n,
    gasSpentWeiByChain: {},
    relayerGasWeiTotal: 0n,
    toolCalls: {},
    signerdRequests: {},
    counters: {},
    latencies: {},
  };
}

let metricsState = createEmptyMetricsState();

export function resetInMemoryMetrics() {
  metricsState = createEmptyMetricsState();
}

function recordLatencySample(name, durationMs) {
  const ms = Number(durationMs);
  if (!Number.isFinite(ms) || ms < 0) return;
  let bucket = metricsState.latencies[name];
  if (!bucket) {
    bucket = { count: 0, sumMs: 0, minMs: ms, maxMs: ms, samples: [] };
    metricsState.latencies[name] = bucket;
  }
  bucket.count += 1;
  bucket.sumMs += ms;
  if (ms < bucket.minMs) bucket.minMs = ms;
  if (ms > bucket.maxMs) bucket.maxMs = ms;
  if (bucket.samples.length < MAX_LATENCY_SAMPLES) {
    bucket.samples.push(ms);
  } else {
    bucket.samples[bucket.count % MAX_LATENCY_SAMPLES] = ms;
  }
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function appendJsonlSafe(record, { homeDir = defaultHome() } = {}) {
  if (process.env.BLACKSMITH_TELEMETRY_DISABLED === '1') return false;
  try {
    const p = telemetryPath(homeDir);
    mkdirSync(dirname(p), { recursive: true });
    const existed = existsSync(p);
    appendFileSync(p, JSON.stringify(record) + '\n', { mode: 0o600 });
    if (!existed) {
      try {
        chmodSync(p, 0o600);
      } catch {
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Record a completed OpenTelemetry-compatible span to telemetry.jsonl and in-memory latency stats.
 */
export function recordSpan(span, opts = {}) {
  const startMs = Number(span.startMs ?? Date.now());
  const endMs = Number(span.endMs ?? startMs + Number(span.durationMs || 0));
  const durationMs = Math.max(0, Number(span.durationMs ?? endMs - startMs));
  const statusObj =
    span.status && typeof span.status === 'object'
      ? {
          code: span.status.code === 'ERROR' ? 'ERROR' : 'OK',
          ...(span.status.message ? { message: redactTelemetryValue(String(span.status.message), 'message') } : {}),
        }
      : { code: 'OK' };

  const record = {
    schema: OTLP_SCHEMA_VERSION,
    recordType: 'span',
    traceId: String(span.traceId || randHex(16)),
    spanId: String(span.spanId || randHex(8)),
    ...(span.parentSpanId ? { parentSpanId: String(span.parentSpanId) } : {}),
    name: String(span.name || 'unnamed'),
    kind: String(span.kind || 'INTERNAL'),
    startTimeUnixNano: nowNs(startMs),
    endTimeUnixNano: nowNs(endMs),
    durationMs,
    ts: endMs,
    status: statusObj,
    attributes: redactAttributes(span.attributes || {}),
    resource: SERVICE_RESOURCE,
  };

  recordLatencySample(record.name, durationMs);
  if (record.name === 'tool.call' && record.attributes.tool) {
    const k = String(record.attributes.tool);
    if (!metricsState.toolCalls[k]) metricsState.toolCalls[k] = { ok: 0, error: 0 };
    if (statusObj.code === 'ERROR') metricsState.toolCalls[k].error += 1;
    else metricsState.toolCalls[k].ok += 1;
  } else if (record.name === 'signerd.dispatch' && record.attributes.method) {
    const k = String(record.attributes.method);
    if (!metricsState.signerdRequests[k]) metricsState.signerdRequests[k] = { ok: 0, error: 0 };
    if (statusObj.code === 'ERROR') metricsState.signerdRequests[k].error += 1;
    else metricsState.signerdRequests[k].ok += 1;
  }

  appendJsonlSafe(record, opts);
  return record;
}

/**
 * Start a live span handle. Call `.end({ status, message, attributes })` when finished.
 */
export function startSpan(name, opts = {}) {
  const traceId = String(opts.traceId || randHex(16));
  const spanId = randHex(8);
  const parentSpanId = opts.parentSpanId ? String(opts.parentSpanId) : '';
  const kind = String(opts.kind || 'INTERNAL');
  const startMs = opts.now != null ? Number(opts.now) : Date.now();
  const hrStart = process.hrtime.bigint();
  const attrs = { ...(opts.attributes || {}) };
  let ended = false;

  return {
    traceId,
    spanId,
    parentSpanId,
    setAttribute(k, v) {
      if (k) attrs[k] = v;
    },
    end(endOpts = {}) {
      if (ended) return null;
      ended = true;
      const elapsedMs =
        endOpts.durationMs != null
          ? Number(endOpts.durationMs)
          : Number(process.hrtime.bigint() - hrStart) / 1e6;
      const endMs = endOpts.now != null ? Number(endOpts.now) : Date.now();
      const mergedAttrs = { ...attrs, ...(endOpts.attributes || {}) };
      const status =
        typeof endOpts.status === 'string'
          ? { code: endOpts.status === 'ERROR' ? 'ERROR' : 'OK', ...(endOpts.message ? { message: endOpts.message } : {}) }
          : endOpts.status || { code: 'OK' };
      return recordSpan(
        {
          traceId,
          spanId,
          parentSpanId,
          name,
          kind,
          startMs,
          endMs,
          durationMs: Math.round(elapsedMs * 1000) / 1000,
          status,
          attributes: mergedAttrs,
        },
        { homeDir: endOpts.homeDir || opts.homeDir },
      );
    },
  };
}

/**
 * Record an arbitrary counter/gauge metric point in telemetry.jsonl and memory.
 */
export function recordMetric(name, value = 1, attributes = {}, opts = {}) {
  const metricName = String(name || 'custom_metric');
  const num = typeof value === 'bigint' ? value : Number(value);
  const ts = opts.now != null ? Number(opts.now) : Date.now();
  const safeAttrs = redactAttributes(attributes);

  if (typeof num === 'bigint') {
    const prev = BigInt(metricsState.counters[metricName] || 0n);
    metricsState.counters[metricName] = (prev + num).toString();
  } else if (Number.isFinite(num)) {
    const prev = Number(metricsState.counters[metricName] || 0);
    metricsState.counters[metricName] = prev + num;
  }

  const record = {
    schema: OTLP_SCHEMA_VERSION,
    recordType: 'metric',
    name: metricName,
    value: typeof num === 'bigint' ? num.toString() : num,
    timeUnixNano: nowNs(ts),
    ts,
    attributes: safeAttrs,
    resource: SERVICE_RESOURCE,
  };
  appendJsonlSafe(record, opts);
  return record;
}

export function recordPolicyDecision(
  { decision, reason = '', chainId = null, opHash = '', stage = 'policy_check', durationMs = 0, attributes = {} } = {},
  opts = {},
) {
  const d = String(decision || 'allow').toLowerCase();
  const norm = d === 'deny' || d === 'approve' ? d : 'allow';
  metricsState.policyDecisions[norm] += 1;
  return recordSpan(
    {
      name: `policy.${stage}`,
      durationMs,
      status: { code: norm === 'deny' ? 'ERROR' : 'OK', ...(reason ? { message: reason } : {}) },
      attributes: {
        decision: norm,
        ...(chainId != null ? { chain_id: Number(chainId) } : {}),
        ...(opHash ? { user_op_hash: String(opHash).toLowerCase() } : {}),
        ...attributes,
      },
    },
    opts,
  );
}

export function recordSimulationOutcome(
  { outcome = 'pass', chainId = null, opHash = '', gasUsed = null, durationMs = 0, reason = '', attributes = {} } = {},
  opts = {},
) {
  const o = String(outcome || 'pass').toLowerCase();
  const norm = o === 'revert' ? 'revert' : o === 'fail' ? 'fail' : 'pass';
  metricsState.simulationOutcomes[norm] += 1;
  return recordSpan(
    {
      name: 'simulation.run',
      durationMs,
      status: { code: norm === 'pass' ? 'OK' : 'ERROR', ...(reason ? { message: reason } : {}) },
      attributes: {
        outcome: norm,
        ...(chainId != null ? { chain_id: Number(chainId) } : {}),
        ...(opHash ? { user_op_hash: String(opHash).toLowerCase() } : {}),
        ...(gasUsed != null ? { gas_used: String(gasUsed) } : {}),
        ...attributes,
      },
    },
    opts,
  );
}

export function recordGasSpent(
  { gasWei = 0n, relayerGasWei = 0n, chainId = null, opHash = '', attributes = {} } = {},
  opts = {},
) {
  const g = BigInt(gasWei || 0n);
  const r = BigInt(relayerGasWei || 0n);
  if (g > 0n) {
    metricsState.gasSpentWeiTotal += g;
    const ck = chainId != null ? String(Number(chainId)) : 'unknown';
    const prev = BigInt(metricsState.gasSpentWeiByChain[ck] || 0n);
    metricsState.gasSpentWeiByChain[ck] = (prev + g).toString();
  }
  if (r > 0n) {
    metricsState.relayerGasWeiTotal += r;
  }
  return recordMetric(
    'gas_spent_wei',
    g,
    {
      relayer_gas_wei: r.toString(),
      ...(chainId != null ? { chain_id: Number(chainId) } : {}),
      ...(opHash ? { user_op_hash: String(opHash).toLowerCase() } : {}),
      ...attributes,
    },
    opts,
  );
}

export function recordBreakerEvent(
  { state = 'TRIPPED', rule = '', reason = '', actor = '', attributes = {} } = {},
  opts = {},
) {
  const st = String(state || '').toUpperCase();
  if (st === 'TRIPPED') {
    metricsState.breakerTrips += 1;
    const rk = String(rule || 'unspecified');
    metricsState.breakerByRule[rk] = (metricsState.breakerByRule[rk] || 0) + 1;
  }
  return recordSpan(
    {
      name: `breaker.${st.toLowerCase()}`,
      status: { code: st === 'TRIPPED' ? 'ERROR' : 'OK', ...(reason ? { message: reason } : {}) },
      attributes: {
        state: st,
        rule: String(rule || ''),
        actor: String(actor || ''),
        ...attributes,
      },
    },
    opts,
  );
}

/**
 * Query persisted telemetry.jsonl records with optional filters.
 */
export function readTelemetry({
  homeDir = defaultHome(),
  name = '',
  recordType = '',
  sinceMs = null,
  untilMs = null,
  limit = 200,
} = {}) {
  const p = telemetryPath(homeDir);
  if (!existsSync(p)) return [];
  const raw = readFileSync(p, 'utf8');
  const out = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let rec;
    try {
      rec = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (name && rec.name !== name) continue;
    if (recordType && rec.recordType !== recordType) continue;
    if (sinceMs != null && Number(rec.ts || 0) < Number(sinceMs)) continue;
    if (untilMs != null && Number(rec.ts || 0) > Number(untilMs)) continue;
    out.push(rec);
  }
  const cap = Number(limit);
  if (Number.isInteger(cap) && cap > 0 && out.length > cap) {
    return out.slice(out.length - cap);
  }
  return out;
}

/**
 * Return a JSON-serializable snapshot of all counters and latency histograms.
 */
export function getMetricsSnapshot({ reset = false } = {}) {
  const latencies = {};
  for (const [k, b] of Object.entries(metricsState.latencies)) {
    const sorted = [...b.samples].sort((a, c) => a - c);
    latencies[k] = {
      count: b.count,
      avgMs: b.count ? Math.round((b.sumMs / b.count) * 1000) / 1000 : 0,
      minMs: b.minMs,
      maxMs: b.maxMs,
      p50Ms: percentile(sorted, 50),
      p95Ms: percentile(sorted, 95),
      p99Ms: percentile(sorted, 99),
    };
  }
  const snap = {
    schema: OTLP_SCHEMA_VERSION,
    resource: SERVICE_RESOURCE,
    policyDecisions: { ...metricsState.policyDecisions },
    simulationOutcomes: { ...metricsState.simulationOutcomes },
    breakerTrips: metricsState.breakerTrips,
    breakerByRule: { ...metricsState.breakerByRule },
    gasSpentWeiTotal: metricsState.gasSpentWeiTotal.toString(),
    gasSpentWeiByChain: { ...metricsState.gasSpentWeiByChain },
    relayerGasWeiTotal: metricsState.relayerGasWeiTotal.toString(),
    toolCalls: JSON.parse(JSON.stringify(metricsState.toolCalls)),
    signerdRequests: JSON.parse(JSON.stringify(metricsState.signerdRequests)),
    counters: { ...metricsState.counters },
    latencies,
  };
  if (reset) resetInMemoryMetrics();
  return snap;
}

function toOtlpAttributes(obj) {
  return Object.entries(obj || {}).map(([key, val]) => {
    if (typeof val === 'boolean') return { key, value: { boolValue: val } };
    if (typeof val === 'number' && Number.isInteger(val)) return { key, value: { intValue: String(val) } };
    if (typeof val === 'number') return { key, value: { doubleValue: val } };
    return { key, value: { stringValue: typeof val === 'string' ? val : JSON.stringify(val) } };
  });
}

/**
 * Export persisted telemetry records and current metrics in OpenTelemetry OTLP/JSON shape.
 */
export function exportOtlpJson({ homeDir = defaultHome(), sinceMs = null, limit = 500 } = {}) {
  const records = readTelemetry({ homeDir, sinceMs, limit });
  const spans = records
    .filter((r) => r.recordType === 'span')
    .map((s) => ({
      traceId: s.traceId,
      spanId: s.spanId,
      ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
      name: s.name,
      kind: s.kind === 'SERVER' ? 2 : s.kind === 'CLIENT' ? 3 : 1,
      startTimeUnixNano: s.startTimeUnixNano,
      endTimeUnixNano: s.endTimeUnixNano,
      attributes: toOtlpAttributes(s.attributes),
      status: {
        code: s.status && s.status.code === 'ERROR' ? 2 : 1,
        ...(s.status && s.status.message ? { message: s.status.message } : {}),
      },
    }));

  const snap = getMetricsSnapshot();
  const tsNano = nowNs();
  const metrics = [
    {
      name: 'blacksmith.policy.decisions',
      sum: {
        isMonotonic: true,
        dataPoints: Object.entries(snap.policyDecisions).map(([decision, count]) => ({
          timeUnixNano: tsNano,
          asInt: String(count),
          attributes: toOtlpAttributes({ decision }),
        })),
      },
    },
    {
      name: 'blacksmith.simulation.outcomes',
      sum: {
        isMonotonic: true,
        dataPoints: Object.entries(snap.simulationOutcomes).map(([outcome, count]) => ({
          timeUnixNano: tsNano,
          asInt: String(count),
          attributes: toOtlpAttributes({ outcome }),
        })),
      },
    },
    {
      name: 'blacksmith.breaker.trips',
      sum: {
        isMonotonic: true,
        dataPoints: [{ timeUnixNano: tsNano, asInt: String(snap.breakerTrips) }],
      },
    },
    {
      name: 'blacksmith.gas.spent_wei',
      sum: {
        isMonotonic: true,
        dataPoints: [{ timeUnixNano: tsNano, asInt: snap.gasSpentWeiTotal }],
      },
    },
  ];

  return {
    resourceSpans: [
      {
        resource: { attributes: toOtlpAttributes(SERVICE_RESOURCE) },
        scopeSpans: [{ scope: { name: 'blacksmith-wallet', version: '2.0.0' }, spans }],
      },
    ],
    resourceMetrics: [
      {
        resource: { attributes: toOtlpAttributes(SERVICE_RESOURCE) },
        scopeMetrics: [{ scope: { name: 'blacksmith-wallet', version: '2.0.0' }, metrics }],
      },
    ],
  };
}
