/**
 * Sequential Multi-Step DAG Execution Planner & Runner with Precondition Guards,
 * Aggregate Policy Pre-Flight, Rollback/Abort-on-Failure, and Persistent Resumable State.
 * Zero npm dependencies.
 */
import { createHash } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { encodeBalanceOf, hashUserOp, isAddress } from '../onchain-ui/kernel.mjs';
import { operationStatus } from './userop-receipt.mjs';
import { getRpcUrl, jrpc } from '../onchain-ui/rpc.mjs';
import { normChain } from '../onchain-ui/chains.mjs';
import { hex, word } from '../onchain-ui/util.mjs';
import {
  blacksmithHome,
  canonicalJson,
  loadPolicy,
  policyEvaluate,
  resolveNamespacePolicy,
} from './policy.mjs';
import {
  aggregateRevertedGas,
  aggregateWindow,
  buildLifetimeBook,
  readLedgerRecords,
  readLegacySpend,
  resolveActiveEntries,
} from './spend-ledger.mjs';
import { activeNamespace, namespaceDir } from './namespace.mjs';
import { parsePaymasterAndData, validatePaymasterPolicy } from './paymaster.mjs';
import { buildWysiwysSummary } from './wysiwys.mjs';
import { recordAuditSafe } from './audit.mjs';
import { signUserOp, submitUserOp } from './aa-sign.mjs';

export const PLAN_STATUSES = {
  CREATED: 'created',
  RUNNING: 'running',
  PAUSED: 'paused',
  COMPLETED: 'completed',
  ABORTED: 'aborted',
  FAILED: 'failed',
};

export const STEP_STATUSES = {
  PENDING: 'pending',
  SUBMITTED: 'submitted',
  RUNNING: 'running',
  PENDING_APPROVAL: 'pending_approval',
  COMPLETED: 'completed',
  FAILED: 'failed',
  ABORTED: 'aborted',
};

const PLAN_HASH_DOMAIN = 'blacksmith-plan-dag-v1\n';
const STEP_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const PLAN_ID_RE = /^plan_[0-9a-f]{16}$/;
const ALLOWANCE_SEL = '0xdd62ed3e';
const MAX_DAG_STEPS = 64;
const DEFAULT_PLAN_TTL_MS = 60 * 60 * 1000;
const LOCK_TIMEOUT_MS = 5000;
const STALE_LOCK_MS = 30_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

export function plansDir(homeDir = blacksmithHome()) {
  return join(homeDir, 'plans');
}

function plansLockPath(homeDir = blacksmithHome()) {
  return join(homeDir, 'plans.lock');
}

export function planRecordPath(planId, homeDir = blacksmithHome()) {
  const id = String(planId || '').trim();
  if (!PLAN_ID_RE.test(id)) {
    throw new Error(`plan: invalid plan_id "${planId}".`);
  }
  return join(plansDir(homeDir), `${id}.json`);
}

export function withPlansLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = plansLockPath(homeDir);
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
        throw new Error(`plans lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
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

function padAddr(addr) {
  return String(addr).replace(/^0x/i, '').toLowerCase().padStart(64, '0');
}

function encodeAllowance(owner, spender) {
  return ALLOWANCE_SEL + padAddr(owner) + padAddr(spender);
}

function parseNonNegBigInt(v, label) {
  if (v == null || v === '') throw new Error(`plan: ${label} is required.`);
  let b;
  try {
    b = BigInt(v);
  } catch {
    throw new Error(`plan: ${label} must be an integer string, number, or bigint.`);
  }
  if (b < 0n) throw new Error(`plan: ${label} must be non-negative.`);
  return b;
}

function normalizeUserOp(raw, label) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`plan: ${label}.user_op must be an object.`);
  }
  const sender = String(raw.sender || '').trim().toLowerCase();
  if (!isAddress(sender)) throw new Error(`plan: ${label}.user_op.sender must be a valid address.`);
  const needHex = (v, field) => {
    const s = String(v == null ? '0x' : v).trim();
    if (!/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`plan: ${label}.user_op.${field} must be 0x-hex.`);
    return s.toLowerCase();
  };
  const num = (v, field) => (v == null || v === '' ? 0n : parseNonNegBigInt(v, `${label}.user_op.${field}`));
  return {
    sender,
    nonce: num(raw.nonce, 'nonce'),
    initCode: needHex(raw.initCode || '0x', 'initCode'),
    callData: needHex(raw.callData, 'callData'),
    callGasLimit: num(raw.callGasLimit, 'callGasLimit'),
    verificationGasLimit: num(raw.verificationGasLimit, 'verificationGasLimit'),
    preVerificationGas: num(raw.preVerificationGas, 'preVerificationGas'),
    maxFeePerGas: num(raw.maxFeePerGas, 'maxFeePerGas'),
    maxPriorityFeePerGas: num(raw.maxPriorityFeePerGas, 'maxPriorityFeePerGas'),
    paymasterAndData: needHex(raw.paymasterAndData || '0x', 'paymasterAndData'),
    signature: needHex(raw.signature || '0x', 'signature'),
  };
}

function serializeUserOp(op) {
  return {
    sender: op.sender,
    nonce: hex(BigInt(op.nonce)),
    initCode: op.initCode,
    callData: op.callData,
    callGasLimit: hex(BigInt(op.callGasLimit)),
    verificationGasLimit: hex(BigInt(op.verificationGasLimit)),
    preVerificationGas: hex(BigInt(op.preVerificationGas)),
    maxFeePerGas: hex(BigInt(op.maxFeePerGas)),
    maxPriorityFeePerGas: hex(BigInt(op.maxPriorityFeePerGas)),
    paymasterAndData: op.paymasterAndData,
    signature: op.signature || '0x',
  };
}

function normalizePrecondition(raw, stepSender, label) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`plan: ${label} must be an object.`);
  }
  const kind = String(raw.kind || '').trim().toLowerCase();
  if (kind === 'balance_floor') {
    const account = raw.account ? String(raw.account).trim().toLowerCase() : stepSender;
    if (!isAddress(account)) throw new Error(`plan: ${label}.account must be a valid address.`);
    let token = '';
    if (raw.token != null && String(raw.token).trim() !== '' && String(raw.token).trim().toLowerCase() !== 'eth') {
      token = String(raw.token).trim().toLowerCase();
      if (!isAddress(token)) throw new Error(`plan: ${label}.token must be a valid ERC-20 address or "eth".`);
    }
    const minAmount = parseNonNegBigInt(raw.min_amount, `${label}.min_amount`);
    return {
      kind: 'balance_floor',
      account,
      token: token || 'eth',
      min_amount: minAmount.toString(),
    };
  }
  if (kind === 'allowance_check') {
    const token = String(raw.token || '').trim().toLowerCase();
    if (!isAddress(token)) throw new Error(`plan: ${label}.token must be a valid ERC-20 address.`);
    const owner = raw.owner ? String(raw.owner).trim().toLowerCase() : stepSender;
    if (!isAddress(owner)) throw new Error(`plan: ${label}.owner must be a valid address.`);
    const spender = String(raw.spender || '').trim().toLowerCase();
    if (!isAddress(spender)) throw new Error(`plan: ${label}.spender must be a valid address.`);
    const minAmount = parseNonNegBigInt(raw.min_amount, `${label}.min_amount`);
    return {
      kind: 'allowance_check',
      token,
      owner,
      spender,
      min_amount: minAmount.toString(),
    };
  }
  if (kind === 'prior_tx_receipt') {
    const stepId = raw.step_id ? String(raw.step_id).trim() : '';
    const txHash = raw.tx_hash ? String(raw.tx_hash).trim().toLowerCase() : '';
    if (!stepId && !txHash) {
      throw new Error(`plan: ${label} (prior_tx_receipt) requires step_id or tx_hash.`);
    }
    if (txHash && !/^0x[0-9a-f]{64}$/.test(txHash)) {
      throw new Error(`plan: ${label}.tx_hash must be a 32-byte 0x-hex transaction hash.`);
    }
    const requireStatus = raw.require_status == null ? 1 : Number(raw.require_status);
    if (requireStatus !== 0 && requireStatus !== 1) {
      throw new Error(`plan: ${label}.require_status must be 0 or 1.`);
    }
    return {
      kind: 'prior_tx_receipt',
      ...(stepId ? { step_id: stepId } : {}),
      ...(txHash ? { tx_hash: txHash } : {}),
      require_status: requireStatus,
    };
  }
  if (kind === 'block_deadline') {
    const hasBlock = raw.max_block != null && raw.max_block !== '';
    const hasTs = raw.max_timestamp != null && raw.max_timestamp !== '';
    if (!hasBlock && !hasTs) {
      throw new Error(`plan: ${label} (block_deadline) requires max_block or max_timestamp.`);
    }
    const out = { kind: 'block_deadline' };
    if (hasBlock) {
      const mb = Number(raw.max_block);
      if (!Number.isInteger(mb) || mb < 0) throw new Error(`plan: ${label}.max_block must be a non-negative integer.`);
      out.max_block = mb;
    }
    if (hasTs) {
      const mt = Number(raw.max_timestamp);
      if (!Number.isInteger(mt) || mt < 0) throw new Error(`plan: ${label}.max_timestamp must be a non-negative integer.`);
      out.max_timestamp = mt;
    }
    return out;
  }
  throw new Error(
    `plan: unsupported precondition kind "${raw.kind}" at ${label}. Expected balance_floor, allowance_check, prior_tx_receipt, or block_deadline.`,
  );
}

/**
 * Validate DAG structure (unique IDs, valid dependency references, acyclicity)
 * and compute a deterministic topological execution order.
 */
export function validateAndSortDag(rawSteps) {
  if (!Array.isArray(rawSteps) || rawSteps.length === 0) {
    throw new Error('plan: steps must be a non-empty array.');
  }
  if (rawSteps.length > MAX_DAG_STEPS) {
    throw new Error(`plan: steps count ${rawSteps.length} exceeds limit ${MAX_DAG_STEPS}.`);
  }

  const byId = new Map();
  const declIndex = new Map();
  const edges = new Map();
  const dependents = new Map();

  for (let i = 0; i < rawSteps.length; i++) {
    const s = rawSteps[i];
    if (!s || typeof s !== 'object' || Array.isArray(s)) {
      throw new Error(`plan: steps[${i}] must be an object.`);
    }
    const id = String(s.step_id || '').trim();
    if (!STEP_ID_RE.test(id)) {
      throw new Error(`plan: steps[${i}].step_id "${id}" must match ${STEP_ID_RE}.`);
    }
    if (byId.has(id)) {
      throw new Error(`plan: duplicate step_id "${id}".`);
    }
    byId.set(id, s);
    declIndex.set(id, i);
    edges.set(id, []);
    dependents.set(id, []);
  }

  const inDegree = new Map();
  for (const id of byId.keys()) inDegree.set(id, 0);

  for (const [id, s] of byId.entries()) {
    const rawDeps = s.depends_on == null ? [] : s.depends_on;
    if (!Array.isArray(rawDeps)) {
      throw new Error(`plan: step "${id}" depends_on must be an array of step_ids.`);
    }
    const seen = new Set();
    for (const d of rawDeps) {
      const depId = String(d || '').trim();
      if (!depId) continue;
      if (depId === id) {
        throw new Error(`plan: DAG cycle detected — step "${id}" depends on itself.`);
      }
      if (!byId.has(depId)) {
        throw new Error(`plan: step "${id}" depends_on unknown step "${depId}".`);
      }
      if (seen.has(depId)) continue;
      seen.add(depId);
      edges.get(id).push(depId);
      dependents.get(depId).push(id);
      inDegree.set(id, inDegree.get(id) + 1);
    }
  }

  // Deterministic Kahn's topological sort (tie-break by original declaration index).
  const ready = [];
  for (const [id, deg] of inDegree.entries()) {
    if (deg === 0) ready.push(id);
  }
  ready.sort((a, b) => declIndex.get(a) - declIndex.get(b));

  const order = [];
  while (ready.length > 0) {
    const cur = ready.shift();
    order.push(cur);
    for (const next of dependents.get(cur)) {
      const nd = inDegree.get(next) - 1;
      inDegree.set(next, nd);
      if (nd === 0) {
        ready.push(next);
        ready.sort((a, b) => declIndex.get(a) - declIndex.get(b));
      }
    }
  }

  if (order.length !== byId.size) {
    const cycleNodes = [...inDegree.entries()]
      .filter(([, deg]) => deg > 0)
      .map(([id]) => id)
      .sort((a, b) => declIndex.get(a) - declIndex.get(b));
    throw new Error(`plan: DAG cycle detected involving steps: ${cycleNodes.join(' -> ')}.`);
  }

  return { order, byId, edges, dependents };
}

export function computePlanHash({ chain_id, sender, expires_at, abort_on_failure, order, steps }) {
  const stepMap = new Map(steps.map((s) => [s.step_id, s]));
  const canonicalSteps = order.map((id) => {
    const s = stepMap.get(id);
    return {
      step_id: s.step_id,
      depends_on: [...(s.depends_on || [])].sort(),
      user_op_hash: s.user_op_hash,
      preconditions: s.preconditions || [],
    };
  });
  return (
    '0x' +
    createHash('sha256')
      .update(
        PLAN_HASH_DOMAIN +
          canonicalJson({
            version: 1,
            chain_id: Number(chain_id),
            sender: String(sender || '').toLowerCase(),
            expires_at: Number(expires_at),
            abort_on_failure: Boolean(abort_on_failure),
            steps: canonicalSteps,
          }),
        'utf8',
      )
      .digest('hex')
  );
}

function makePlanId(planHash, now) {
  return (
    'plan_' +
    createHash('sha256')
      .update(`${planHash}:${now}:${Math.random()}`, 'utf8')
      .digest('hex')
      .slice(0, 16)
  );
}

function addMap(map, key, val) {
  if (val === 0n) return;
  map[key] = (map[key] || 0n) + val;
}

function checkAggregateLedger(dir, aggregate, stepCount, pol, { now, chainId, session, includeLegacy, paymasterOps }) {
  const records = readLedgerRecords(dir);
  const legacy = includeLegacy ? readLegacySpend(dir) : null;
  const { active } = resolveActiveEntries(records, { now });

  // 1. Lifetime caps
  const lifetime = buildLifetimeBook(active, legacy);
  if (pol.max_native_total_wei != null && lifetime.native + aggregate.native > pol.max_native_total_wei) {
    return `policy: aggregate DAG native+prefund (${aggregate.native} wei) plus lifetime spend (${lifetime.native} wei) exceeds max_native_total_wei (${pol.max_native_total_wei} wei).`;
  }
  for (const [tok, amt] of Object.entries(aggregate.erc20)) {
    const cap = pol.max_erc20_total && pol.max_erc20_total[tok];
    if (cap != null && (lifetime.erc20[tok] || 0n) + amt > cap) {
      return `policy: aggregate DAG token ${tok} outflow (${amt}) plus lifetime spend (${lifetime.erc20[tok] || 0n}) exceeds max_erc20_total (${cap}).`;
    }
  }

  // 2. Rolling spend windows
  for (const [durKey, win] of Object.entries(pol.windows || {})) {
    const agg = aggregateWindow(active, { now, windowMs: win.seconds * 1000 });
    if (win.max_native_wei != null && agg.native + aggregate.native > win.max_native_wei) {
      return `policy: aggregate DAG native+prefund (${aggregate.native} wei) plus ${durKey} spend (${agg.native} wei) exceeds ${durKey} window cap ${win.max_native_wei}.`;
    }
    if (win.max_prefund_wei != null && agg.prefund + aggregate.prefund > win.max_prefund_wei) {
      return `policy: aggregate DAG prefund (${aggregate.prefund} wei) plus ${durKey} prefund (${agg.prefund} wei) exceeds ${durKey} window prefund cap ${win.max_prefund_wei}.`;
    }
    for (const [tok, amt] of Object.entries(aggregate.erc20)) {
      const cap = win.max_erc20 && win.max_erc20[tok];
      if (cap != null && (agg.erc20[tok] || 0n) + amt > cap) {
        return `policy: aggregate DAG token ${tok} (${amt}) plus ${durKey} spend (${agg.erc20[tok] || 0n}) exceeds ${durKey} window cap ${cap}.`;
      }
    }
  }

  // 3. Rolling gas & relayer windows
  const gl = pol.gas_limits;
  if (gl) {
    for (const [durKey, win] of Object.entries(gl.max_gas_wei_window || {})) {
      if (win.limit == null) continue;
      const windowMs = win.seconds * 1000;
      const agg = aggregateWindow(active, { now, windowMs });
      const rev = aggregateRevertedGas(records, { now, windowMs });
      const next = agg.gasWei + rev.gasWei + aggregate.gasWei;
      if (next > win.limit) {
        return `policy: aggregate DAG cumulative gas (${next} wei) exceeds ${durKey} gas_limits.max_gas_wei_window cap ${win.limit}.`;
      }
    }
    for (const [durKey, win] of Object.entries(gl.max_relayer_wei_window || {})) {
      if (win.limit == null) continue;
      const windowMs = win.seconds * 1000;
      const agg = aggregateWindow(active, { now, windowMs });
      const rev = aggregateRevertedGas(records, { now, windowMs });
      const next = agg.relayerGasWei + rev.relayerGasWei + aggregate.relayerGasWei;
      if (next > win.limit) {
        return `policy: aggregate DAG relayer gas (${next} wei) exceeds ${durKey} gas_limits.max_relayer_wei_window cap ${win.limit}.`;
      }
    }
    if (gl.max_reverted_gas_wei_per_hour != null) {
      const rev1h = aggregateRevertedGas(records, { now, windowMs: 3600 * 1000 });
      if (rev1h.gasWei >= gl.max_reverted_gas_wei_per_hour) {
        return `policy: 1h reverted gas waste (${rev1h.gasWei} wei) reached gas_limits.max_reverted_gas_wei_per_hour ${gl.max_reverted_gas_wei_per_hour}.`;
      }
    }
  }

  // 4. Recipient tier rolling windows
  for (const [addr, flow] of Object.entries(aggregate.byRecipient)) {
    for (const tier of pol.recipient_tiers || []) {
      if (!tier.addresses.includes(addr)) continue;
      for (const [durKey, win] of Object.entries(tier.windows || {})) {
        const agg = aggregateWindow(active, { now, windowMs: win.seconds * 1000 });
        const prev = agg.byRecipient[addr] || { native: 0n, erc20: {} };
        if (win.max_native_wei != null && prev.native + flow.native > win.max_native_wei) {
          return `policy: aggregate DAG native send to ${addr} (${prev.native + flow.native} wei) exceeds recipient tier "${tier.name}" ${durKey} cap ${win.max_native_wei}.`;
        }
        for (const [tok, amt] of Object.entries(flow.erc20)) {
          const cap = win.max_erc20 && win.max_erc20[tok];
          if (cap != null && (prev.erc20[tok] || 0n) + amt > cap) {
            return `policy: aggregate DAG token ${tok} send to ${addr} (${(prev.erc20[tok] || 0n) + amt}) exceeds recipient tier "${tier.name}" ${durKey} cap ${cap}.`;
          }
        }
      }
    }
  }

  // 5. Rate limits (existing active ops + DAG step count)
  const rl = pol.rate_limits;
  if (rl) {
    const checkWindowCount = (maxOps, intervalSeconds, filter, label) => {
      if (maxOps == null || !intervalSeconds) return '';
      const cutoff = now - intervalSeconds * 1000;
      let count = 0;
      for (const e of active) {
        if (e.ts < cutoff) continue;
        if (filter.chainId != null && e.chainId !== filter.chainId) continue;
        if (filter.session && e.session !== filter.session) continue;
        count += 1;
      }
      if (count + stepCount > maxOps) {
        return `policy: aggregate DAG (${stepCount} steps) plus ${count} active ops exceeds ${label} rate limit (${maxOps} ops / ${intervalSeconds}s).`;
      }
      return '';
    };
    const checkBucket = (bucket, filter, label) => {
      if (!bucket) return '';
      const e1 = checkWindowCount(bucket.max_ops_per_hour, 3600, filter, `${label} hourly`);
      if (e1) return e1;
      const e2 = checkWindowCount(bucket.max_ops_per_day, 86400, filter, `${label} daily`);
      if (e2) return e2;
      return checkWindowCount(bucket.max_ops, bucket.interval_seconds, filter, label);
    };
    const gErr = checkBucket(rl, {}, 'global');
    if (gErr) return gErr;
    if (chainId != null && rl.per_chain && rl.per_chain[String(chainId)]) {
      const cErr = checkBucket(rl.per_chain[String(chainId)], { chainId }, `chain ${chainId}`);
      if (cErr) return cErr;
    }
    if (session && rl.per_session) {
      const sErr = checkBucket(rl.per_session, { session }, `session ${session}`);
      if (sErr) return sErr;
    }
    for (const rule of rl.custom || []) {
      const err = checkBucket(
        rule,
        {
          chainId: rule.scope === 'chain' ? chainId : null,
          session: rule.scope === 'session' ? session : '',
        },
        `${rule.scope} ${rule.interval_seconds}s`,
      );
      if (err) return err;
    }
  }

  // 6. Paymaster rolling window aggregate
  if (paymasterOps.length > 0 && pol.paymaster_policy && pol.paymaster_policy.enabled) {
    let totalPmGas = 0n;
    for (const pmStep of paymasterOps) {
      const pmCheck = validatePaymasterPolicy(pmStep.op, pol, {
        now,
        prefund: pmStep.prefund,
        activeEntries: active,
      });
      if (!pmCheck.ok) return pmCheck.error;
      totalPmGas += pmStep.prefund;
    }
    const pmWin = pol.paymaster_policy.max_gas_wei_per_window || {};
    for (const [durKey, win] of Object.entries(pmWin)) {
      if (win.limit == null) continue;
      const agg = aggregateWindow(active, { now, windowMs: win.seconds * 1000 });
      if (agg.paymasterGasWei + totalPmGas > win.limit) {
        return `policy: aggregate DAG paymaster gas (${agg.paymasterGasWei + totalPmGas} wei) exceeds paymaster_policy ${durKey} cap ${win.limit}.`;
      }
    }
  }

  return '';
}

/**
 * Aggregate Policy Pre-Flight across the entire DAG before step 1 executes.
 * Evaluates every step individually AND enforces cumulative spend, gas envelope,
 * recipient allowlists/tiers, rolling windows, and rate limits across all steps.
 */
export function preflightPlanPolicy(plan, policy = loadPolicy(), opts = {}) {
  const now = opts.now != null ? Number(opts.now) : Date.now();
  if (plan.expires_at != null && now >= Number(plan.expires_at)) {
    return {
      ok: false,
      action: 'DENY',
      error: `plan: plan ${plan.plan_id || ''} has expired (expires_at=${plan.expires_at}, now=${now}).`,
      triggers: ['plan_expired'],
      aggregate: null,
      step_evaluations: [],
    };
  }
  if (!policy || policy.missing) {
    return {
      ok: false,
      action: 'DENY',
      error: 'policy: no policy.json. Copy mcp/policy.example.json and set allow_recipients before executing a DAG plan.',
      triggers: ['missing_policy'],
      aggregate: null,
      step_evaluations: [],
    };
  }

  const ns = activeNamespace(opts.namespace);
  let effective = policy;
  if (ns) {
    try {
      effective = resolveNamespacePolicy(policy, ns);
    } catch (e) {
      return {
        ok: false,
        action: 'DENY',
        error: (e && e.message) || String(e),
        triggers: ['namespace_error'],
        aggregate: null,
        step_evaluations: [],
      };
    }
  }

  const stepMap = new Map(plan.steps.map((s) => [s.step_id, s]));
  const pendingIds = (plan.order || plan.steps.map((s) => s.step_id)).filter((id) => {
    const s = stepMap.get(id);
    return s && ![STEP_STATUSES.COMPLETED, STEP_STATUSES.ABORTED, STEP_STATUSES.FAILED].includes(s.status);
  });

  const aggregate = {
    native: 0n,
    prefund: 0n,
    gasWei: 0n,
    relayerGasWei: 0n,
    erc20: {},
    byRecipient: {},
  };
  const paymasterOps = [];
  const stepEvaluations = [];
  const allTriggers = [];
  let anyApprove = false;

  for (const id of pendingIds) {
    const step = stepMap.get(id);
    const op = normalizeUserOp(step.user_op, `step "${id}"`);
    const ev = policyEvaluate(op, policy, {
      namespace: ns,
      now,
      balanceSnapshot: opts.balanceSnapshot,
      baseFeePerGas: opts.baseFeePerGas,
      relayerGasWei: opts.relayerGasWei,
      relayerBalanceWei: opts.relayerBalanceWei,
    });
    stepEvaluations.push({ step_id: id, action: ev.action, reason: ev.reason, triggers: ev.triggers || [] });
    if (ev.action === 'DENY') {
      return {
        ok: false,
        action: 'DENY',
        error: `Step "${id}" denied by policy: ${ev.reason}`,
        triggers: ev.triggers || [ev.reason],
        aggregate: null,
        step_evaluations: stepEvaluations,
      };
    }
    if (ev.action === 'APPROVE') {
      anyApprove = true;
      for (const tr of ev.triggers || []) allTriggers.push(`${id}: ${tr}`);
    }

    const mv = ev.move;
    if (mv) {
      aggregate.native += mv.native || 0n;
      aggregate.prefund += mv.prefund || 0n;
      aggregate.gasWei += mv.gasWei || 0n;
      aggregate.relayerGasWei += mv.relayerGasWei || 0n;
      for (const [tok, amt] of mv.spent || []) {
        addMap(aggregate.erc20, tok, amt);
      }
      for (const [tok, , amt] of mv.allow || []) {
        addMap(aggregate.erc20, tok, amt);
      }
      for (const [addr, flow] of Object.entries(mv.byRecipient || {})) {
        if (!aggregate.byRecipient[addr]) aggregate.byRecipient[addr] = { native: 0n, erc20: {} };
        aggregate.byRecipient[addr].native += flow.native || 0n;
        for (const [tok, amt] of Object.entries(flow.erc20 || {})) {
          addMap(aggregate.byRecipient[addr].erc20, tok, amt);
        }
      }
      if (parsePaymasterAndData(op.paymasterAndData).hasPaymaster) {
        paymasterOps.push({ op, prefund: mv.prefund || 0n });
      }
    }
  }

  // Enforce cumulative aggregate ceilings across the entire DAG.
  if (effective.max_native_wei != null && aggregate.native > effective.max_native_wei) {
    return {
      ok: false,
      action: 'DENY',
      error: `policy: aggregate DAG native+deposit+prefund (${aggregate.native} wei across ${pendingIds.length} steps) exceeds max_native_wei (${effective.max_native_wei} wei).`,
      triggers: ['aggregate_max_native_wei'],
      aggregate: serializeAggregate(aggregate),
      step_evaluations: stepEvaluations,
    };
  }
  for (const [tok, amt] of Object.entries(aggregate.erc20)) {
    const cap = effective.max_erc20 && effective.max_erc20[tok];
    if (cap != null && amt > cap) {
      return {
        ok: false,
        action: 'DENY',
        error: `policy: aggregate DAG token ${tok} outflow (${amt} across ${pendingIds.length} steps) exceeds max_erc20 (${cap}).`,
        triggers: ['aggregate_max_erc20'],
        aggregate: serializeAggregate(aggregate),
        step_evaluations: stepEvaluations,
      };
    }
  }
  if (
    effective.gas_limits &&
    effective.gas_limits.min_relayer_balance_wei != null &&
    opts.relayerBalanceWei != null
  ) {
    const remaining = BigInt(opts.relayerBalanceWei) - aggregate.relayerGasWei;
    if (remaining < effective.gas_limits.min_relayer_balance_wei) {
      return {
        ok: false,
        action: 'DENY',
        error: `policy: aggregate DAG relayer gas (${aggregate.relayerGasWei} wei) would drop relayer balance below gas_limits.min_relayer_balance_wei (${effective.gas_limits.min_relayer_balance_wei} wei).`,
        triggers: ['aggregate_min_relayer_balance'],
        aggregate: serializeAggregate(aggregate),
        step_evaluations: stepEvaluations,
      };
    }
  }

  const homeDir = opts.homeDir || blacksmithHome();
  const ledgerCtx = {
    now,
    chainId: plan.chain_id != null ? Number(plan.chain_id) : null,
    session: opts.session ? String(opts.session).toLowerCase() : '',
    paymasterOps,
  };
  if (ns) {
    const nsErr = checkAggregateLedger(namespaceDir(homeDir, ns), aggregate, pendingIds.length, effective, {
      ...ledgerCtx,
      includeLegacy: false,
    });
    if (nsErr) {
      return {
        ok: false,
        action: 'DENY',
        error: nsErr,
        triggers: ['aggregate_namespace_ledger'],
        aggregate: serializeAggregate(aggregate),
        step_evaluations: stepEvaluations,
      };
    }
  }
  const rootErr = checkAggregateLedger(homeDir, aggregate, pendingIds.length, policy, {
    ...ledgerCtx,
    includeLegacy: true,
  });
  if (rootErr) {
    return {
      ok: false,
      action: 'DENY',
      error: rootErr,
      triggers: ['aggregate_ledger'],
      aggregate: serializeAggregate(aggregate),
      step_evaluations: stepEvaluations,
    };
  }

  return {
    ok: true,
    action: anyApprove ? 'APPROVE' : 'ALLOW',
    error: '',
    triggers: allTriggers,
    aggregate: serializeAggregate(aggregate),
    step_evaluations: stepEvaluations,
  };
}

function serializeAggregate(agg) {
  return {
    native_wei: agg.native.toString(),
    prefund_wei: agg.prefund.toString(),
    gas_wei: agg.gasWei.toString(),
    relayer_gas_wei: agg.relayerGasWei.toString(),
    erc20: Object.fromEntries(Object.entries(agg.erc20).map(([k, v]) => [k, v.toString()])),
    by_recipient: Object.fromEntries(
      Object.entries(agg.byRecipient).map(([addr, f]) => [
        addr,
        {
          native_wei: f.native.toString(),
          erc20: Object.fromEntries(Object.entries(f.erc20).map(([t, v]) => [t, v.toString()])),
        },
      ]),
    ),
  };
}

/**
 * Evaluate a single per-step precondition guard on-chain.
 */
export async function evaluatePrecondition(precond, ctx = {}) {
  const rpcUrl = ctx.rpcUrl || getRpcUrl();
  const rpc = ctx.jrpcFn || jrpc;
  const callFn = ctx.callFn || ((to, data) => rpc(rpcUrl, 'eth_call', [{ to, data }, 'latest'], 10000));

  if (precond.kind === 'balance_floor') {
    const min = BigInt(precond.min_amount);
    let actual;
    if (!precond.token || precond.token === 'eth') {
      const hexBal = await rpc(rpcUrl, 'eth_getBalance', [precond.account, 'latest'], 10000);
      actual = word(hexBal);
    } else {
      const hexBal = await callFn(precond.token, encodeBalanceOf(precond.account));
      actual = word(hexBal);
    }
    if (actual < min) {
      return {
        ok: false,
        kind: 'balance_floor',
        error: `precondition balance_floor failed: ${precond.account} ${precond.token} balance ${actual} < required floor ${min}.`,
      };
    }
    return { ok: true, kind: 'balance_floor', actual: actual.toString(), min: min.toString() };
  }

  if (precond.kind === 'allowance_check') {
    const min = BigInt(precond.min_amount);
    const hexAllow = await callFn(precond.token, encodeAllowance(precond.owner, precond.spender));
    const actual = word(hexAllow);
    if (actual < min) {
      return {
        ok: false,
        kind: 'allowance_check',
        error: `precondition allowance_check failed: ${precond.token} allowance(${precond.owner}, ${precond.spender}) is ${actual} < required ${min}.`,
      };
    }
    return { ok: true, kind: 'allowance_check', actual: actual.toString(), min: min.toString() };
  }

  if (precond.kind === 'prior_tx_receipt') {
    let txHash = precond.tx_hash || '';
    if (!txHash && precond.step_id && ctx.plan) {
      const depStep = (ctx.plan.steps || []).find((s) => s.step_id === precond.step_id);
      if (!depStep || depStep.status !== STEP_STATUSES.COMPLETED || !depStep.tx_hash) {
        return {
          ok: false,
          kind: 'prior_tx_receipt',
          error: `precondition prior_tx_receipt failed: upstream step "${precond.step_id}" has no completed tx_hash.`,
        };
      }
      txHash = depStep.tx_hash;
    }
    const receipt = await rpc(rpcUrl, 'eth_getTransactionReceipt', [txHash], 10000);
    if (!receipt || typeof receipt !== 'object') {
      return {
        ok: false,
        kind: 'prior_tx_receipt',
        error: `precondition prior_tx_receipt failed: transaction receipt for ${txHash} not found.`,
      };
    }
    const status = Number(word(receipt.status ?? '0x0'));
    const want = precond.require_status ?? 1;
    if (status !== want) {
      return {
        ok: false,
        kind: 'prior_tx_receipt',
        error: `precondition prior_tx_receipt failed: tx ${txHash} receipt status is ${status} (expected ${want}).`,
      };
    }
    return { ok: true, kind: 'prior_tx_receipt', tx_hash: txHash, status };
  }

  if (precond.kind === 'block_deadline') {
    const block = await rpc(rpcUrl, 'eth_getBlockByNumber', ['latest', false], 10000);
    if (!block || typeof block !== 'object') {
      return {
        ok: false,
        kind: 'block_deadline',
        error: 'precondition block_deadline failed: unable to fetch latest block.',
      };
    }
    const curBlock = Number(word(block.number ?? '0x0'));
    const curTs = Number(word(block.timestamp ?? '0x0'));
    if (precond.max_block != null && curBlock > precond.max_block) {
      return {
        ok: false,
        kind: 'block_deadline',
        error: `precondition block_deadline failed: current block ${curBlock} exceeds max_block ${precond.max_block}.`,
      };
    }
    if (precond.max_timestamp != null && curTs > precond.max_timestamp) {
      return {
        ok: false,
        kind: 'block_deadline',
        error: `precondition block_deadline failed: current block timestamp ${curTs} exceeds max_timestamp ${precond.max_timestamp}.`,
      };
    }
    return { ok: true, kind: 'block_deadline', block: curBlock, timestamp: curTs };
  }

  return { ok: false, kind: String(precond.kind || 'unknown'), error: `Unknown precondition kind "${precond.kind}".` };
}

export async function evaluateStepPreconditions(step, ctx = {}) {
  const results = [];
  for (const precond of step.preconditions || []) {
    const res = await evaluatePrecondition(precond, ctx);
    results.push(res);
    if (!res.ok) return { ok: false, failed: res, results };
  }
  return { ok: true, failed: null, results };
}

function writePlanRecord(plan, homeDir) {
  const dir = plansDir(homeDir);
  mkdirSync(dir, { recursive: true });
  try {
    chmodSync(dir, 0o700);
  } catch {
  }
  const p = planRecordPath(plan.plan_id, homeDir);
  writeFileSync(p, JSON.stringify(plan, null, 2) + '\n', { mode: 0o600 });
  chmodSync(p, 0o600);
  return plan;
}

function readPlanUnlocked(planId, homeDir) {
  const p = planRecordPath(planId, homeDir);
  if (!existsSync(p)) return null;
  try {
    return JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    throw new Error(`plan: corrupt plan record at ${p}.`);
  }
}

function buildStepPlanGraph(plan, step, stepIndex) {
  return {
    plan_id: plan.plan_id,
    plan_hash: plan.plan_hash,
    step_id: step.step_id,
    step_index: stepIndex,
    total_steps: plan.order.length,
    depends_on: step.depends_on,
    preconditions_count: (step.preconditions || []).length,
    aggregate_native_wei: (plan.aggregate && plan.aggregate.native_wei) || '0',
    aggregate_gas_wei: (plan.aggregate && plan.aggregate.gas_wei) || '0',
    aggregate_erc20: (plan.aggregate && plan.aggregate.erc20) || {},
  };
}

/**
 * Create, validate, pre-flight against Policy v2 (including aggregate spend/gas ceilings),
 * bind WYSIWYS summary hashes, and persist a sequential multi-step DAG execution plan.
 */
export function createPlan(rawPlan, opts = {}) {
  if (!rawPlan || typeof rawPlan !== 'object' || Array.isArray(rawPlan)) {
    throw new Error('plan: plan specification must be an object.');
  }
  const chainId = normChain(rawPlan.chain ?? rawPlan.chain_id);
  const now = opts.now != null ? Number(opts.now) : Date.now();
  const expiresAt =
    rawPlan.expires_at != null
      ? Number(rawPlan.expires_at)
      : now + Math.max(1000, Number(rawPlan.ttl_seconds || DEFAULT_PLAN_TTL_MS / 1000) * 1000);
  if (!Number.isFinite(expiresAt) || expiresAt <= now) {
    throw new Error('plan: expires_at must be in the future.');
  }
  const abortOnFailure = rawPlan.abort_on_failure !== false;
  const { order, byId, edges } = validateAndSortDag(rawPlan.steps);

  const normalizedSteps = [];
  let planSender = rawPlan.sender ? String(rawPlan.sender).trim().toLowerCase() : '';
  if (planSender && !isAddress(planSender)) {
    throw new Error('plan: sender must be a valid address.');
  }

  for (const id of order) {
    const rawStep = byId.get(id);
    const op = normalizeUserOp(rawStep.user_op, `step "${id}"`);
    if (!planSender) planSender = op.sender;
    else if (op.sender !== planSender) {
      throw new Error(`plan: step "${id}" sender ${op.sender} does not match plan sender ${planSender}.`);
    }
    const rawPreconds = rawStep.preconditions == null ? [] : rawStep.preconditions;
    if (!Array.isArray(rawPreconds)) {
      throw new Error(`plan: step "${id}" preconditions must be an array.`);
    }
    const preconditions = rawPreconds.map((p, idx) => {
      const norm = normalizePrecondition(p, op.sender, `step "${id}".preconditions[${idx}]`);
      if (norm.kind === 'prior_tx_receipt' && norm.step_id) {
        if (!byId.has(norm.step_id)) {
          throw new Error(`plan: step "${id}" prior_tx_receipt references unknown step "${norm.step_id}".`);
        }
        if (order.indexOf(norm.step_id) >= order.indexOf(id)) {
          throw new Error(
            `plan: step "${id}" prior_tx_receipt references "${norm.step_id}" which is not strictly upstream in the DAG.`,
          );
        }
      }
      return norm;
    });
    const userOpHash = hashUserOp({ ...op, signature: '0x' }, chainId).toLowerCase();
    normalizedSteps.push({
      step_id: id,
      description: String(rawStep.description || ''),
      depends_on: edges.get(id),
      user_op: serializeUserOp(op),
      user_op_hash: userOpHash,
      preconditions,
      status: STEP_STATUSES.PENDING,
      approval_id: '',
      wysiwys_summary_hash: '',
      wysiwys_summary: '',
      tx_hash: '',
      error: '',
      started_at: null,
      completed_at: null,
      failed_at: null,
    });
  }

  const draftPlan = {
    version: 1,
    plan_id: '',
    plan_hash: '',
    chain_id: chainId,
    sender: planSender,
    status: PLAN_STATUSES.CREATED,
    abort_on_failure: abortOnFailure,
    created_at: now,
    updated_at: now,
    expires_at: expiresAt,
    order,
    steps: normalizedSteps,
    aggregate: null,
    preflight_action: 'ALLOW',
    preflight_triggers: [],
    failed_step: '',
    abort_reason: '',
    rollback_report: null,
  };

  // Run aggregate policy pre-flight BEFORE persisting or executing step 1.
  const policy = opts.policy || loadPolicy(opts.policyOpts);
  const homeDir = opts.homeDir || blacksmithHome();
  const preflight = preflightPlanPolicy(draftPlan, policy, {
    ...opts,
    now,
    homeDir,
  });
  if (!preflight.ok) {
    recordAuditSafe(
      {
        event: 'PLAN_PREFLIGHT_DENY',
        chain_id: chainId,
        account: planSender,
        policy_hash: (policy && policy.policyHash) || '',
        actor: opts.actor || 'agent',
        namespace: activeNamespace(opts.namespace),
        decision: 'DENY',
        result: 'denied',
        details: { error: preflight.error, step_count: normalizedSteps.length },
      },
      { homeDir, now },
    );
    throw new Error(preflight.error);
  }

  draftPlan.aggregate = preflight.aggregate;
  draftPlan.preflight_action = preflight.action;
  draftPlan.preflight_triggers = preflight.triggers;
  draftPlan.plan_hash = computePlanHash(draftPlan);
  draftPlan.plan_id = makePlanId(draftPlan.plan_hash, now);

  // Bind deterministic WYSIWYS summaryHash for every step (including the DAG plan graph).
  for (let i = 0; i < draftPlan.steps.length; i++) {
    const step = draftPlan.steps[i];
    const planGraph = buildStepPlanGraph(draftPlan, step, i);
    const w = buildWysiwysSummary({
      userOp: step.user_op,
      chainId,
      userOpHash: step.user_op_hash,
      planGraph,
    });
    step.wysiwys_summary_hash = w.summaryHash;
    step.wysiwys_summary = w.summaryText;
  }

  return withPlansLock(homeDir, () => {
    writePlanRecord(draftPlan, homeDir);
    recordAuditSafe(
      {
        event: 'PLAN_CREATED',
        chain_id: chainId,
        account: planSender,
        policy_hash: (policy && policy.policyHash) || '',
        actor: opts.actor || 'agent',
        namespace: activeNamespace(opts.namespace),
        decision: preflight.action,
        result: 'created',
        details: {
          plan_id: draftPlan.plan_id,
          plan_hash: draftPlan.plan_hash,
          step_count: draftPlan.steps.length,
          aggregate_native_wei: draftPlan.aggregate.native_wei,
          aggregate_gas_wei: draftPlan.aggregate.gas_wei,
        },
      },
      { homeDir, now },
    );
    return draftPlan;
  });
}

export function getPlan(planId, { homeDir = blacksmithHome() } = {}) {
  return withPlansLock(homeDir, () => readPlanUnlocked(planId, homeDir));
}

export function listPlans({ status = '', homeDir = blacksmithHome() } = {}) {
  const dir = plansDir(homeDir);
  if (!existsSync(dir)) return [];
  const want = String(status || '').trim().toLowerCase();
  return withPlansLock(homeDir, () => {
    const files = readdirSync(dir).filter((f) => /^plan_[0-9a-f]{16}\.json$/.test(f));
    const out = [];
    for (const f of files) {
      const rec = readPlanUnlocked(f.slice(0, -5), homeDir);
      if (!rec) continue;
      if (want && rec.status !== want) continue;
      out.push(rec);
    }
    out.sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0));
    return out;
  });
}

export function abortPlan(planId, { reason = 'Manually aborted', actor = 'operator', now = Date.now(), homeDir = blacksmithHome() } = {}) {
  return withPlansLock(homeDir, () => {
    const plan = readPlanUnlocked(planId, homeDir);
    if (!plan) throw new Error(`Plan ${planId} not found.`);
    if (plan.status === PLAN_STATUSES.COMPLETED) {
      throw new Error(`Plan ${planId} is already completed and cannot be aborted.`);
    }
    plan.status = PLAN_STATUSES.ABORTED;
    plan.abort_reason = String(reason || 'Manually aborted');
    plan.updated_at = now;
    for (const step of plan.steps) {
      if (step.status === STEP_STATUSES.PENDING || step.status === STEP_STATUSES.PENDING_APPROVAL) {
        step.status = STEP_STATUSES.ABORTED;
        step.error = plan.abort_reason;
      }
    }
    writePlanRecord(plan, homeDir);
    recordAuditSafe(
      {
        event: 'PLAN_ABORTED',
        chain_id: plan.chain_id,
        account: plan.sender,
        actor,
        decision: 'ABORTED',
        result: 'aborted',
        details: { plan_id: plan.plan_id, reason: plan.abort_reason },
      },
      { homeDir, now },
    );
    return plan;
  });
}

function collectTransitiveDependents(startId, steps) {
  const byDep = new Map();
  for (const s of steps) {
    for (const d of s.depends_on || []) {
      if (!byDep.has(d)) byDep.set(d, []);
      byDep.get(d).push(s.step_id);
    }
  }
  const visited = new Set();
  const stack = [...(byDep.get(startId) || [])];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (visited.has(cur)) continue;
    visited.add(cur);
    for (const nxt of byDep.get(cur) || []) stack.push(nxt);
  }
  return visited;
}

async function defaultExecuteStep({ step, plan, planGraph, opts }) {
  const op = normalizeUserOp(step.user_op, `step "${step.step_id}"`);
  const userOpHash = hashUserOp(op, plan.chain_id).toLowerCase();
  const draft = buildWysiwysSummary({ userOp: op, userOpHash, chainId: plan.chain_id, planGraph });
  if (userOpHash !== step.user_op_hash || draft.summaryHash !== step.wysiwys_summary_hash) {
    throw new Error('WYSIWYS_TAMPER: plan step changed after drafting.');
  }
  const signed = await signUserOp(op, {
    signer: opts.signer || 'auto',
    chainId: plan.chain_id,
    namespace: opts.namespace,
    policyOpts: opts.policyOpts,
    planGraph,
    skipSimulation: opts.skipSimulation,
    jrpcFn: opts.jrpcFn,
    now: opts.now,
  });
  if (signed.status === 'pending_approval') {
    return {
      status: 'pending_approval',
      approval_id: signed.approval_id,
      userOpHash: signed.userOpHash,
      summaryHash: signed.summaryHash,
    };
  }
  const submitted = await submitUserOp(signed.op, {
    live: opts.live === true,
    dry_run: opts.live !== true,
    chain: plan.chain_id,
    eoa: opts.eoa,
    gasPayer: opts.gasPayer || 'auto',
    exclusiveRpc: opts.exclusiveRpc === true,
    namespace: opts.namespace,
    policyOpts: opts.policyOpts,
    expectedSummaryHash: signed.summaryHash,
    planGraph,
    skipSimulation: opts.skipSimulation,
    jrpcFn: opts.jrpcFn,
    now: opts.now,
  });
  if (submitted.status === 'pending_approval') {
    return {
      status: 'pending_approval',
      approval_id: submitted.approval_id,
      userOpHash: submitted.userOpHash,
      summaryHash: submitted.summaryHash,
    };
  }
  if (submitted.dry_run) {
    if (submitted.simulationOk !== true) {
      throw new Error(`Dry-run simulation failed for step "${step.step_id}": ${submitted.simulation}`);
    }
    return {
      status: 'completed',
      dry_run: true,
      userOpHash: submitted.userOpHash,
      txHash: '',
      simulation: submitted.simulation,
    };
  }
  return {
    status: 'submitted',
    dry_run: false,
    userOpHash: submitted.userOpHash,
    txHash: submitted.txHash || submitted.tx || '',
  };
}

/**
 * Execute (or resume) a persisted sequential DAG plan.
 * Evaluates per-step preconditions before each step, persists live transitions only,
 * and enforces abort-on-failure / rollback semantics cleanly.
 */
export async function runPlan(planId, opts = {}) {
  const homeDir = opts.homeDir || blacksmithHome();
  const nowFn = typeof opts.now === 'function' ? opts.now : () => (opts.now != null ? Number(opts.now) : Date.now());
  const preview = opts.live !== true;
  const auditTransition = (entry, context) => recordAuditSafe(
    preview ? { ...entry, event: entry.event.replace('PLAN_', 'PLAN_PREVIEW_') } : entry,
    context,
  );
  // Keep a preview's dependency state in memory. Only a live run advances
  // persisted steps, including when a preview pauses or fails.
  const save = (p) => {
    if (preview) return;
    return withPlansLock(homeDir, () => {
      p.updated_at = nowFn();
      return writePlanRecord(p, homeDir);
    });
  };

  const plan = getPlan(planId, { homeDir });
  if (!plan) throw new Error(`Plan ${planId} not found.`);
  if (!preview && plan.steps.some((step) => step.status === STEP_STATUSES.COMPLETED && !step.tx_hash)) {
    throw new Error('This plan contains a completed step without a transaction hash. Reconcile its history before creating a new plan.');
  }
  if (plan.status === PLAN_STATUSES.COMPLETED) {
    return { status: PLAN_STATUSES.COMPLETED, plan };
  }
  if (plan.status === PLAN_STATUSES.ABORTED) {
    throw new Error(`Plan ${planId} was aborted (${plan.abort_reason || 'aborted'}) and cannot be resumed.`);
  }
  if (plan.status === PLAN_STATUSES.FAILED) {
    throw new Error(`Plan ${planId} failed (${plan.abort_reason || 'failed'}) and cannot be resumed.`);
  }

  // Reconcile a previous broadcast before preflight, expiry, or retry. A
  // missing receipt or transport failure must never resubmit the operation.
  const broadcast = plan.steps.find(s => s.status === STEP_STATUSES.SUBMITTED);
  if (broadcast) {
    const rpc = opts.jrpcFn || jrpc;
    const receipt = await rpc(opts.rpcUrl || getRpcUrl(), 'eth_getTransactionReceipt', [broadcast.tx_hash], 10000);
    const status = operationStatus(receipt, broadcast.tx_hash, broadcast.user_op_hash);
    if (status === 'PENDING') return { status: PLAN_STATUSES.PAUSED, waiting_step: broadcast.step_id, plan };
    if (status === 'FAILED') {
      broadcast.status = STEP_STATUSES.FAILED;
      broadcast.error = 'Submitted operation reverted.';
      plan.status = PLAN_STATUSES.FAILED;
      plan.abort_reason = broadcast.error;
      save(plan);
      return { status: plan.status, failed_step: broadcast.step_id, error: broadcast.error, plan };
    }
    broadcast.status = STEP_STATUSES.COMPLETED;
    broadcast.completed_at = nowFn();
    save(plan);
  }
  if (preview) plan.dry_run = true;
  const startNow = nowFn();
  if (startNow >= Number(plan.expires_at)) {
    plan.status = PLAN_STATUSES.ABORTED;
    plan.abort_reason = `Plan expired at ${plan.expires_at} (now=${startNow}).`;
    for (const s of plan.steps) {
      if (s.status === STEP_STATUSES.PENDING || s.status === STEP_STATUSES.PENDING_APPROVAL) {
        s.status = STEP_STATUSES.ABORTED;
        s.error = plan.abort_reason;
      }
    }
    save(plan);
    return { status: PLAN_STATUSES.ABORTED, failed_step: '', error: plan.abort_reason, plan };
  }

  // Re-run aggregate policy pre-flight on remaining steps before executing/resuming.
  const policy = opts.policy || loadPolicy(opts.policyOpts);
  const preflight = preflightPlanPolicy(plan, policy, {
    ...opts,
    now: startNow,
    homeDir,
  });
  if (!preflight.ok) {
    plan.status = PLAN_STATUSES.ABORTED;
    plan.abort_reason = preflight.error;
    for (const s of plan.steps) {
      if (s.status === STEP_STATUSES.PENDING || s.status === STEP_STATUSES.PENDING_APPROVAL) {
        s.status = STEP_STATUSES.ABORTED;
        s.error = preflight.error;
      }
    }
    save(plan);
    auditTransition(
      {
        event: 'PLAN_ABORTED',
        chain_id: plan.chain_id,
        account: plan.sender,
        actor: opts.actor || 'agent',
        decision: 'DENY',
        result: 'preflight_failed',
        details: { plan_id: plan.plan_id, reason: preflight.error },
      },
      { homeDir, now: startNow },
    );
    return { status: PLAN_STATUSES.ABORTED, failed_step: '', error: preflight.error, plan };
  }

  plan.status = PLAN_STATUSES.RUNNING;
  save(plan);

  const stepMap = new Map(plan.steps.map((s) => [s.step_id, s]));
  const execFn = typeof opts.executeStep === 'function' ? opts.executeStep : defaultExecuteStep;
  const priorFailure = plan.order.map(id => stepMap.get(id)).find(s => s?.status === STEP_STATUSES.FAILED);
  let anyFailed = Boolean(priorFailure);
  let firstFailedStep = priorFailure?.step_id || '';
  let firstError = priorFailure?.error || '';

  for (let i = 0; i < plan.order.length; i++) {
    const id = plan.order[i];
    const step = stepMap.get(id);
    if (!step || [STEP_STATUSES.COMPLETED, STEP_STATUSES.ABORTED, STEP_STATUSES.FAILED].includes(step.status)) {
      continue;
    }

    const stepNow = nowFn();
    if (stepNow >= Number(plan.expires_at)) {
      const err = `Plan ${plan.plan_id} expired before step "${id}".`;
      step.status = STEP_STATUSES.ABORTED;
      step.error = err;
      plan.status = PLAN_STATUSES.ABORTED;
      plan.abort_reason = err;
      for (const s of plan.steps) {
        if (s.status === STEP_STATUSES.PENDING) {
          s.status = STEP_STATUSES.ABORTED;
          s.error = err;
        }
      }
      save(plan);
      return { status: PLAN_STATUSES.ABORTED, failed_step: id, error: err, plan };
    }

    // Verify all upstream depends_on steps completed.
    const failedDep = (step.depends_on || []).find((d) => {
      const ds = stepMap.get(d);
      return !ds || ds.status !== STEP_STATUSES.COMPLETED;
    });
    if (failedDep) {
      step.status = STEP_STATUSES.ABORTED;
      step.error = `Upstream dependency "${failedDep}" did not complete.`;
      save(plan);
      continue;
    }

    // Evaluate all per-step precondition guards on-chain.
    const preCheck = await evaluateStepPreconditions(step, {
      plan,
      rpcUrl: opts.rpcUrl,
      jrpcFn: opts.jrpcFn,
      callFn: opts.callFn,
    });
    if (!preCheck.ok) {
      const errMsg = preCheck.failed.error;
      step.status = STEP_STATUSES.FAILED;
      step.error = errMsg;
      step.failed_at = stepNow;
      anyFailed = true;
      if (!firstFailedStep) {
        firstFailedStep = id;
        firstError = errMsg;
      }

      if (plan.abort_on_failure) {
        plan.status = PLAN_STATUSES.ABORTED;
        plan.failed_step = id;
        plan.abort_reason = errMsg;
        for (const rem of plan.steps) {
          if (rem.status === STEP_STATUSES.PENDING || rem.status === STEP_STATUSES.PENDING_APPROVAL) {
            rem.status = STEP_STATUSES.ABORTED;
            rem.error = `Aborted due to precondition failure in step "${id}".`;
          }
        }
        if (!preview && typeof opts.onRollback === 'function') {
          const completedSteps = plan.steps.filter((s) => s.status === STEP_STATUSES.COMPLETED);
          plan.rollback_report = await opts.onRollback({ plan, failedStep: step, completedSteps });
        }
        save(plan);
        auditTransition(
          {
            event: 'PLAN_ABORTED',
            chain_id: plan.chain_id,
            account: plan.sender,
            user_op_hash: step.user_op_hash,
            actor: opts.actor || 'agent',
            decision: 'ABORTED',
            result: 'precondition_failed',
            details: { plan_id: plan.plan_id, failed_step: id, error: errMsg },
          },
          { homeDir, now: stepNow },
        );
        return { status: PLAN_STATUSES.ABORTED, failed_step: id, error: errMsg, plan };
      }

      // Non-global abort: abort only transitive dependents.
      const deps = collectTransitiveDependents(id, plan.steps);
      for (const depId of deps) {
        const ds = stepMap.get(depId);
        if (ds && ds.status === STEP_STATUSES.PENDING) {
          ds.status = STEP_STATUSES.ABORTED;
          ds.error = `Aborted due to failure in upstream step "${id}".`;
        }
      }
      save(plan);
      continue;
    }

    // Execute step
    step.status = STEP_STATUSES.RUNNING;
    step.started_at = stepNow;
    save(plan);

    const planGraph = buildStepPlanGraph(plan, step, i);
    try {
      const res = await execFn({ step, plan, planGraph, opts });
      if (res && res.status === 'pending_approval') {
        step.status = STEP_STATUSES.PENDING_APPROVAL;
        step.approval_id = res.approval_id || '';
        plan.status = PLAN_STATUSES.PAUSED;
        save(plan);
        return {
          status: PLAN_STATUSES.PAUSED,
          waiting_step: id,
          approval_id: step.approval_id,
          summary_hash: res.summaryHash || step.wysiwys_summary_hash,
          plan,
        };
      }
      if (!preview && res?.status === 'submitted' && /^0x[0-9a-f]{64}$/i.test(res.txHash)) {
        step.status = STEP_STATUSES.SUBMITTED;
        step.tx_hash = res.txHash.toLowerCase();
        plan.status = PLAN_STATUSES.PAUSED;
        save(plan);
        return { status: plan.status, waiting_step: id, tx_hash: step.tx_hash, plan };
      }
      if (!res || res.status !== 'completed' || (!preview && (res.dry_run || !(res.txHash || res.tx_hash)))) {
        throw new Error('Step execution did not return a confirmed result for the requested mode.');
      }
      step.status = STEP_STATUSES.COMPLETED;
      step.tx_hash = String((res && (res.txHash || res.tx_hash)) || '').toLowerCase();
      step.completed_at = nowFn();
      step.error = '';
      save(plan);
      auditTransition(
        {
          event: 'PLAN_STEP_COMPLETED',
          chain_id: plan.chain_id,
          account: plan.sender,
          user_op_hash: step.user_op_hash,
          tx_hash: step.tx_hash,
          actor: opts.actor || 'agent',
          decision: 'ALLOW',
          result: 'ok',
          details: { plan_id: plan.plan_id, step_id: id, wysiwys_summary_hash: step.wysiwys_summary_hash },
        },
        { homeDir, now: step.completed_at },
      );
    } catch (e) {
      const errMsg = (e && e.message) || String(e);
      step.status = STEP_STATUSES.FAILED;
      step.error = errMsg;
      step.failed_at = nowFn();
      anyFailed = true;
      if (!firstFailedStep) {
        firstFailedStep = id;
        firstError = errMsg;
      }

      if (plan.abort_on_failure) {
        plan.status = PLAN_STATUSES.ABORTED;
        plan.failed_step = id;
        plan.abort_reason = errMsg;
        for (const rem of plan.steps) {
          if (rem.status === STEP_STATUSES.PENDING || rem.status === STEP_STATUSES.PENDING_APPROVAL) {
            rem.status = STEP_STATUSES.ABORTED;
            rem.error = `Aborted due to execution failure in step "${id}".`;
          }
        }
        if (!preview && typeof opts.onRollback === 'function') {
          const completedSteps = plan.steps.filter((s) => s.status === STEP_STATUSES.COMPLETED);
          plan.rollback_report = await opts.onRollback({ plan, failedStep: step, completedSteps });
        }
        save(plan);
        auditTransition(
          {
            event: 'PLAN_ABORTED',
            chain_id: plan.chain_id,
            account: plan.sender,
            user_op_hash: step.user_op_hash,
            actor: opts.actor || 'agent',
            decision: 'ABORTED',
            result: 'step_failed',
            details: { plan_id: plan.plan_id, failed_step: id, error: errMsg },
          },
          { homeDir, now: step.failed_at },
        );
        return { status: PLAN_STATUSES.ABORTED, failed_step: id, error: errMsg, plan };
      }

      const deps = collectTransitiveDependents(id, plan.steps);
      for (const depId of deps) {
        const ds = stepMap.get(depId);
        if (ds && ds.status === STEP_STATUSES.PENDING) {
          ds.status = STEP_STATUSES.ABORTED;
          ds.error = `Aborted due to failure in upstream step "${id}".`;
        }
      }
      save(plan);
    }
  }

  plan.status = anyFailed ? PLAN_STATUSES.FAILED : PLAN_STATUSES.COMPLETED;
  if (anyFailed) {
    plan.failed_step = firstFailedStep;
    plan.abort_reason = firstError;
  }
  save(plan);
  auditTransition(
    {
      event: anyFailed ? 'PLAN_FAILED' : 'PLAN_COMPLETED',
      chain_id: plan.chain_id,
      account: plan.sender,
      actor: opts.actor || 'agent',
      decision: anyFailed ? 'FAILED' : 'COMPLETED',
      result: anyFailed ? 'failed' : 'ok',
      details: { plan_id: plan.plan_id, step_count: plan.steps.length },
    },
    { homeDir, now: nowFn() },
  );
  return {
    status: plan.status,
    ...(anyFailed ? { failed_step: firstFailedStep, error: firstError } : {}),
    plan,
  };
}
