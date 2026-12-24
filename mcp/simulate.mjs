/**
 * Pre-sign / pre-submit state-diff simulation verifier and EIP-7702 recipient policy gate.
 * Supports eth_simulateV1 and debug_traceCall (prestateTracer diffMode + callTracer)
 * with graceful fallback when an RPC lacks trace/simulate methods.
 * Zero npm dependencies.
 */
import {
  ENTRY_POINT,
  TRANSFER_TOPIC,
  WITHDRAWN_TOPIC,
  ZERO_ADDR,
  isAddress,
  isEnableOp,
  logTopicAddr,
  parseWithdrawnData,
  requiredPrefund,
} from '../onchain-ui/kernel.mjs';
import { getRpcUrl, jrpc } from '../onchain-ui/rpc.mjs';
import { is7702 } from '../onchain-ui/dest.mjs';
import { word } from '../onchain-ui/util.mjs';
import { keccak256 } from './eth-crypto.mjs';
import { parsePaymasterAndData } from './paymaster.mjs';
import { canonicalJson } from './policy.mjs';
import { decodeCallData, decodeKnownInnerCall } from './tools-decode.mjs';
import { normalizeIntent, sanitizeRevertReason } from './taint.mjs';

export const APPROVAL_TOPIC = '0x8c5be1e5ebec7d0bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925';
const NATIVE_TRACE_ADDR = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';

const UNSUPPORTED_RPC_RE =
  /method\s+(not\s+found|not\s+available|does\s+not\s+exist|not\s+supported|not\s+implemented)|-32601|unknown\s+method|unsupported\s+method|not\s+supported|not\s+enabled|disabled|debug_trace|eth_simulate/i;

function isUnsupportedRpcError(err) {
  const msg = String((err && err.message) || err || '');
  return UNSUPPORTED_RPC_RE.test(msg);
}

function addBigMap(map, key, delta) {
  if (delta === 0n) return;
  const k = String(key).toLowerCase();
  const next = (map[k] || 0n) + delta;
  if (next === 0n) delete map[k];
  else map[k] = next;
}

function addNestedBigMap(outer, k1, k2, delta) {
  if (delta === 0n) return;
  const a = String(k1).toLowerCase();
  const b = String(k2).toLowerCase();
  if (!outer[a]) outer[a] = {};
  const next = (outer[a][b] || 0n) + delta;
  if (next === 0n) {
    delete outer[a][b];
    if (!Object.keys(outer[a]).length) delete outer[a];
  } else {
    outer[a][b] = next;
  }
}

function parseLogEntry(log, kernel, state) {
  if (!log || !Array.isArray(log.topics) || !log.topics.length) return;
  const t0 = String(log.topics[0] || '').toLowerCase();
  const addr = String(log.address || '').toLowerCase();

  if (t0 === TRANSFER_TOPIC && log.topics.length >= 3) {
    const from = logTopicAddr(log.topics[1]).toLowerCase();
    const to = logTopicAddr(log.topics[2]).toLowerCase();
    const amount = word(log.data || '0x0');
    if (amount === 0n) return;
    if (addr === NATIVE_TRACE_ADDR) {
      state.transfers.push({ kind: 'native', from, to, amount });
      if (!state.hasPrestateNative) {
        addBigMap(state.nativeDeltas, from, -amount);
        addBigMap(state.nativeDeltas, to, amount);
      }
    } else {
      state.transfers.push({ kind: 'erc20', token: addr, from, to, amount });
      addNestedBigMap(state.erc20Deltas, addr, from, -amount);
      addNestedBigMap(state.erc20Deltas, addr, to, amount);
    }
    return;
  }

  if (t0 === APPROVAL_TOPIC && log.topics.length >= 3) {
    const owner = logTopicAddr(log.topics[1]).toLowerCase();
    const spender = logTopicAddr(log.topics[2]).toLowerCase();
    const value = word(log.data || '0x0');
    if (owner === kernel) {
      state.approvals.push({ token: addr, owner, spender, value });
    }
    return;
  }

  if (t0 === WITHDRAWN_TOPIC && addr === ENTRY_POINT.toLowerCase() && log.topics.length >= 2) {
    const account = logTopicAddr(log.topics[1]).toLowerCase();
    const parsed = parseWithdrawnData(log.data || '0x');
    if (parsed && parsed.amount > 0n) {
      state.transfers.push({
        kind: 'deposit',
        from: account,
        to: parsed.to.toLowerCase(),
        amount: parsed.amount,
      });
    }
  }
}

function walkCallTracer(node, kernel, state, isRoot = true) {
  if (!node || typeof node !== 'object') return;
  if (node.error || node.revertReason) {
    const reason = sanitizeRevertReason(node.revertReason || node.error);
    if (isRoot) {
      state.reverted = true;
      state.revertReason = reason;
    } else {
      state.warnings.push(`Internal subcall to ${node.to || 'unknown'} reverted: ${reason}`);
    }
    return;
  }
  const val = node.value ? word(node.value) : 0n;
  const from = String(node.from || '').toLowerCase();
  const to = String(node.to || '').toLowerCase();
  if (val > 0n && isAddress(from) && isAddress(to)) {
    state.transfers.push({ kind: 'native', from, to, amount: val });
    if (!state.hasPrestateNative) {
      addBigMap(state.nativeDeltas, from, -val);
      addBigMap(state.nativeDeltas, to, val);
    }
  }
  if (Array.isArray(node.logs)) {
    for (const log of node.logs) parseLogEntry(log, kernel, state);
  }
  if (Array.isArray(node.calls)) {
    for (const sub of node.calls) walkCallTracer(sub, kernel, state, false);
  }
}

function finalizeDiff(kernel, state) {
  const kernelNativeDelta = state.nativeDeltas[kernel] || 0n;
  const kernelNativeOut = kernelNativeDelta < 0n ? -kernelNativeDelta : 0n;
  const kernelNativeIn = kernelNativeDelta > 0n ? kernelNativeDelta : 0n;

  const kernelErc20Out = {};
  const kernelErc20In = {};
  for (const [tok, byAddr] of Object.entries(state.erc20Deltas)) {
    const d = byAddr[kernel] || 0n;
    if (d < 0n) kernelErc20Out[tok] = -d;
    else if (d > 0n) kernelErc20In[tok] = d;
  }

  const recipients = {};
  const addRecip = (addr, kind, amount, token = '') => {
    const a = String(addr).toLowerCase();
    if (!isAddress(a) || a === kernel) return;
    if (!recipients[a]) recipients[a] = { native: 0n, deposit: 0n, erc20: {} };
    if (kind === 'native') recipients[a].native += amount;
    else if (kind === 'deposit') recipients[a].deposit += amount;
    else if (kind === 'erc20' && token) {
      const t = token.toLowerCase();
      recipients[a].erc20[t] = (recipients[a].erc20[t] || 0n) + amount;
    }
  };

  for (const [addr, d] of Object.entries(state.nativeDeltas)) {
    if (addr !== kernel && d > 0n) addRecip(addr, 'native', d);
  }
  for (const [tok, byAddr] of Object.entries(state.erc20Deltas)) {
    for (const [addr, d] of Object.entries(byAddr)) {
      if (addr !== kernel && d > 0n) addRecip(addr, 'erc20', d, tok);
    }
  }
  for (const x of state.transfers) {
    if (x.kind === 'deposit' && x.from === kernel && x.amount > 0n) {
      addRecip(x.to, 'deposit', x.amount);
    }
  }

  const serializable = {
    kernel,
    kernelNativeOut: kernelNativeOut.toString(),
    kernelNativeIn: kernelNativeIn.toString(),
    kernelErc20Out: Object.fromEntries(Object.entries(kernelErc20Out).map(([k, v]) => [k, v.toString()])),
    kernelErc20In: Object.fromEntries(Object.entries(kernelErc20In).map(([k, v]) => [k, v.toString()])),
    approvals: state.approvals.map((a) => ({
      token: a.token,
      owner: a.owner,
      spender: a.spender,
      value: a.value.toString(),
    })),
    recipients: Object.fromEntries(
      Object.entries(recipients).map(([addr, r]) => [
        addr,
        {
          native: r.native.toString(),
          deposit: r.deposit.toString(),
          erc20: Object.fromEntries(Object.entries(r.erc20).map(([t, v]) => [t, v.toString()])),
        },
      ]),
    ),
  };

  return {
    kernel,
    nativeDeltas: state.nativeDeltas,
    kernelNativeOut,
    kernelNativeIn,
    erc20Deltas: state.erc20Deltas,
    kernelErc20Out,
    kernelErc20In,
    approvals: state.approvals,
    transfers: state.transfers,
    recipients,
    stateDiffHash: keccak256(Buffer.from('blacksmith-diff-v1\n' + canonicalJson(serializable), 'utf8')),
  };
}

function buildAllowedSet(policy) {
  const allowed = new Set((policy.allow_recipients || []).map((a) => String(a).toLowerCase()));
  for (const tier of policy.recipient_tiers || []) {
    for (const a of tier.addresses || []) allowed.add(String(a).toLowerCase());
  }
  for (const c of Object.keys(policy.contracts || {})) allowed.add(c.toLowerCase());
  return allowed;
}

/**
 * Verify simulated state diffs against Policy v2 caps, allowlists, and approval rules.
 */
export function verifyDiffAgainstPolicy(diff, op, policy) {
  if (!policy || policy.missing) return '';
  const allowed = buildAllowedSet(policy);
  const kernel = diff.kernel;

  const prefund = parsePaymasterAndData(op.paymasterAndData).hasPaymaster ? 0n : requiredPrefund(
    BigInt(op.callGasLimit || 0n),
    BigInt(op.verificationGasLimit || 0n),
    BigInt(op.preVerificationGas || 0n),
    BigInt(op.maxFeePerGas || 0n),
  );

  // Deposit outflows from kernel also count toward max_native_wei, matching policy.mjs.
  let depositOut = 0n;
  for (const x of diff.transfers) {
    if (x.kind === 'deposit' && x.from === kernel) depositOut += x.amount;
  }

  if (policy.max_native_wei != null && diff.kernelNativeOut + depositOut + prefund > policy.max_native_wei) {
    return `simulation: simulated native+deposit+prefund outflow (${diff.kernelNativeOut + depositOut + prefund} wei) exceeds policy max_native_wei (${policy.max_native_wei} wei).`;
  }

  for (const [tok, outAmt] of Object.entries(diff.kernelErc20Out)) {
    const cap = policy.max_erc20 && policy.max_erc20[tok];
    const hasContractRule = Boolean(policy.contracts && policy.contracts[tok]);
    if (cap == null && !hasContractRule) {
      return `simulation: unexpected ERC-20 drain of ${outAmt} on token ${tok} (no max_erc20 cap in policy).`;
    }
    if (cap != null && outAmt > cap) {
      return `simulation: simulated ERC-20 outflow of ${outAmt} on ${tok} exceeds policy max_erc20 (${cap}).`;
    }
  }

  for (const app of diff.approvals) {
    if (app.value === 0n) continue;
    if (!allowed.has(app.spender)) {
      return `simulation: hidden or unexpected ERC-20 approval of ${app.value} on ${app.token} to non-allowlisted spender ${app.spender}.`;
    }
    const cap = policy.max_erc20 && policy.max_erc20[app.token];
    const hasContractRule = Boolean(policy.contracts && policy.contracts[app.token]);
    if (cap == null && !hasContractRule) {
      return `simulation: unexpected ERC-20 approval on ${app.token} to ${app.spender} (no max_erc20 cap in policy).`;
    }
    if (cap != null && app.value > cap) {
      return `simulation: simulated ERC-20 approval of ${app.value} on ${app.token} to ${app.spender} exceeds policy max_erc20 (${cap}).`;
    }
  }

  // Every recipient receiving direct transfers from the Kernel or net positive inflows when Kernel lost assets must be allowlisted.
  for (const x of diff.transfers) {
    if (x.from !== kernel || x.to === kernel) continue;
    if (x.to === ZERO_ADDR) {
      return `simulation: unexpected burn transfer of ${x.amount} (${x.kind}${x.token ? ` ${x.token}` : ''}) to zero address.`;
    }
    if (!allowed.has(x.to)) {
      return `simulation: unexpected recipient ${x.to} received ${x.amount} (${x.kind}${x.token ? ` ${x.token}` : ''}), not on policy allowlist.`;
    }
  }
  const kernelHadOutflow = diff.kernelNativeOut > 0n || Object.keys(diff.kernelErc20Out).length > 0 || depositOut > 0n;
  if (kernelHadOutflow) {
    for (const [addr, rec] of Object.entries(diff.recipients)) {
      if (addr === ENTRY_POINT.toLowerCase()) continue;
      const gotAny = rec.native > 0n || rec.deposit > 0n || Object.keys(rec.erc20).length > 0;
      if (gotAny && !allowed.has(addr)) {
        return `simulation: unexpected recipient ${addr} gained assets during UserOp, not on policy allowlist.`;
      }
    }
  }

  return '';
}

/**
 * Verify simulated state diffs against a declared structured UserOp intent.
 * Catches unexpected drains, hidden approvals, unexpected recipients, and fee-on-transfer shortfalls.
 */
export function verifyDiffAgainstIntent(diff, rawIntent) {
  const intent = normalizeIntent(rawIntent);
  const bps = BigInt(intent.maxSlippageBps || 0);
  const maxWithSlippage = (amt) => (amt * (10000n + bps)) / 10000n;
  const minWithSlippage = (amt) => (amt * (10000n - bps)) / 10000n;

  // Aggregate expected outflows by asset and by recipient.
  let expectedNativeMax = 0n;
  let expectedDepositMax = 0n;
  const expectedErc20Max = {};
  const expectedRecipNativeMin = {};
  const expectedRecipDepositMin = {};
  const expectedRecipErc20Min = {};

  for (const o of intent.expectedOutflows) {
    const amt = BigInt(o.amount);
    const maxAmt = BigInt(o.maxAmount);
    if (o.kind === 'eth') {
      expectedNativeMax += maxWithSlippage(maxAmt);
      if (o.to) expectedRecipNativeMin[o.to] = (expectedRecipNativeMin[o.to] || 0n) + minWithSlippage(amt);
    } else if (o.kind === 'deposit') {
      expectedDepositMax += maxWithSlippage(maxAmt);
      if (o.to) expectedRecipDepositMin[o.to] = (expectedRecipDepositMin[o.to] || 0n) + minWithSlippage(amt);
    } else if (o.kind === 'erc20') {
      expectedErc20Max[o.token] = (expectedErc20Max[o.token] || 0n) + maxWithSlippage(maxAmt);
      if (o.to) {
        if (!expectedRecipErc20Min[o.to]) expectedRecipErc20Min[o.to] = {};
        expectedRecipErc20Min[o.to][o.token] =
          (expectedRecipErc20Min[o.to][o.token] || 0n) + minWithSlippage(amt);
      }
    }
  }

  // 1. Check Kernel native outflow.
  if (diff.kernelNativeOut > expectedNativeMax) {
    return `intent mismatch: Kernel native ETH outflow (${diff.kernelNativeOut} wei) exceeds declared intent max (${expectedNativeMax} wei).`;
  }

  // 2. Check Kernel deposit outflow.
  let actualDepositOut = 0n;
  for (const x of diff.transfers) {
    if (x.kind === 'deposit' && x.from === diff.kernel) actualDepositOut += x.amount;
  }
  if (actualDepositOut > expectedDepositMax) {
    return `intent mismatch: Kernel EntryPoint deposit outflow (${actualDepositOut} wei) exceeds declared intent max (${expectedDepositMax} wei).`;
  }

  // 3. Check Kernel ERC-20 outflows (unexpected token drains or excess amount).
  for (const [tok, outAmt] of Object.entries(diff.kernelErc20Out)) {
    const allowedMax = expectedErc20Max[tok];
    if (allowedMax == null) {
      return `intent mismatch: unexpected ERC-20 drain of ${outAmt} on undeclared token ${tok}.`;
    }
    if (outAmt > allowedMax) {
      return `intent mismatch: Kernel ERC-20 outflow of ${outAmt} on ${tok} exceeds declared intent max (${allowedMax}).`;
    }
  }

  // 4. Check hidden / excess approvals.
  for (const app of diff.approvals) {
    if (app.value === 0n) continue;
    const match = intent.expectedApprovals.find(
      (e) => e.token === app.token && e.spender === app.spender,
    );
    if (!match) {
      return `intent mismatch: hidden ERC-20 approval of ${app.value} on ${app.token} to undeclared spender ${app.spender}.`;
    }
    if (app.value > BigInt(match.maxAmount)) {
      return `intent mismatch: ERC-20 approval of ${app.value} on ${app.token} to ${app.spender} exceeds declared maxAmount (${match.maxAmount}).`;
    }
  }

  // 5. Check unexpected recipients.
  const expectedRecipSet = new Set(intent.expectedRecipients);
  for (const [addr, rec] of Object.entries(diff.recipients)) {
    if (addr === ENTRY_POINT.toLowerCase()) continue;
    const gotAny = rec.native > 0n || rec.deposit > 0n || Object.keys(rec.erc20).length > 0;
    if (gotAny && !expectedRecipSet.has(addr)) {
      return `intent mismatch: unexpected recipient ${addr} received assets not declared in intent.`;
    }
  }

  // 6. Check fee-on-transfer / callback shortfall on declared recipients.
  for (const [addr, minNative] of Object.entries(expectedRecipNativeMin)) {
    const got = (diff.recipients[addr] && diff.recipients[addr].native) || 0n;
    if (got < minNative) {
      return `intent mismatch: recipient ${addr} received ${got} wei native ETH, below expected minimum ${minNative} wei.`;
    }
  }
  for (const [addr, minDep] of Object.entries(expectedRecipDepositMin)) {
    const got = (diff.recipients[addr] && diff.recipients[addr].deposit) || 0n;
    if (got < minDep) {
      return `intent mismatch: recipient ${addr} received ${got} wei deposit withdrawal, below expected minimum ${minDep} wei.`;
    }
  }
  for (const [addr, tokMap] of Object.entries(expectedRecipErc20Min)) {
    for (const [tok, minAmt] of Object.entries(tokMap)) {
      const got = (diff.recipients[addr] && diff.recipients[addr].erc20 && diff.recipients[addr].erc20[tok]) || 0n;
      if (got < minAmt) {
        return `intent mismatch: fee-on-transfer or shortfall on ${tok} — recipient ${addr} received ${got}, below expected minimum ${minAmt}.`;
      }
    }
  }

  return '';
}

/**
 * Run state-diff simulation via eth_simulateV1 or debug_traceCall (prestateTracer + callTracer).
 */
export async function simulateStateDiff(op, opts = {}) {
  const kernel = String((op && op.sender) || '').toLowerCase();
  if (!isAddress(kernel)) {
    return { ok: false, supported: false, method: 'none', reverted: false, error: 'simulation: invalid UserOp sender.', warnings: [], diff: null };
  }

  if (isEnableOp(op)) {
    return {
      ok: true,
      supported: true,
      skipped: true,
      method: 'skip-enable',
      reverted: false,
      error: '',
      warnings: ['Session enable UserOp skipped state-diff simulation (bare-selector call may revert by design).'],
      diff: null,
    };
  }

  const rpcUrl = opts.rpcUrl || getRpcUrl();
  const rpc = opts.jrpcFn || jrpc;
  const blockTag = opts.blockTag || 'latest';
  const requireSimulation =
    opts.requireSimulation != null
      ? Boolean(opts.requireSimulation)
      : Boolean(opts.policy && opts.policy.require_simulation);

  const callObj = { from: ENTRY_POINT, to: kernel, data: op.callData };
  const state = {
    hasPrestateNative: false,
    nativeDeltas: {},
    erc20Deltas: {},
    approvals: [],
    transfers: [],
    reverted: false,
    revertReason: '',
    warnings: [],
  };

  let method = 'none';
  let supported = false;

  // 1. Try eth_simulateV1 (with traceTransfers: true).
  try {
    const simRes = await rpc(
      rpcUrl,
      'eth_simulateV1',
      [
        {
          blockStateCalls: [{ calls: [callObj] }],
          validation: false,
          traceTransfers: true,
        },
        blockTag,
      ],
      15000,
    );
    if (Array.isArray(simRes) && simRes[0] && Array.isArray(simRes[0].calls) && simRes[0].calls[0]) {
      supported = true;
      method = 'eth_simulateV1';
      const callRes = simRes[0].calls[0];
      if (callRes.status === '0x0' || callRes.status === 0 || callRes.error) {
        state.reverted = true;
        state.revertReason = sanitizeRevertReason((callRes.error && callRes.error.message) || 'execution reverted');
      } else {
        for (const log of callRes.logs || []) {
          parseLogEntry(log, kernel, state);
        }
      }
    }
  } catch (e) {
    if (!isUnsupportedRpcError(e)) {
      // Unexpected RPC error (e.g. revert inside simulateV1); fall through to debug_traceCall only if unsupported.
      state.warnings.push(`eth_simulateV1 failed: ${sanitizeRevertReason((e && e.message) || e)}`);
    }
  }

  // 2. Fallback to debug_traceCall (prestateTracer diffMode + callTracer withLog).
  if (!supported) {
    let preOk = false;
    let callOk = false;

    try {
      const preRes = await rpc(
        rpcUrl,
        'debug_traceCall',
        [callObj, blockTag, { tracer: 'prestateTracer', tracerConfig: { diffMode: true } }],
        15000,
      );
      if (preRes && typeof preRes === 'object' && (preRes.pre || preRes.post)) {
        preOk = true;
        state.hasPrestateNative = true;
        const pre = preRes.pre || {};
        const post = preRes.post || {};
        const addrs = new Set([...Object.keys(pre), ...Object.keys(post)]);
        for (const rawAddr of addrs) {
          const a = rawAddr.toLowerCase();
          const preAcc = pre[rawAddr] || pre[a] || {};
          const postAcc = post[rawAddr] || post[a] || {};
          if (preAcc.balance == null && postAcc.balance == null) continue;
          const before = preAcc.balance != null ? word(preAcc.balance) : 0n;
          const after = postAcc.balance != null ? word(postAcc.balance) : before;
          addBigMap(state.nativeDeltas, a, after - before);
        }
      }
    } catch (e) {
      if (!isUnsupportedRpcError(e)) {
        state.warnings.push(`debug_traceCall(prestateTracer) failed: ${sanitizeRevertReason((e && e.message) || e)}`);
      }
    }

    try {
      const callRes = await rpc(
        rpcUrl,
        'debug_traceCall',
        [callObj, blockTag, { tracer: 'callTracer', tracerConfig: { withLog: true } }],
        15000,
      );
      if (callRes && typeof callRes === 'object' && (callRes.type || callRes.from || callRes.calls || callRes.logs || callRes.error)) {
        callOk = true;
        walkCallTracer(callRes, kernel, state, true);
      }
    } catch (e) {
      if (!isUnsupportedRpcError(e)) {
        state.warnings.push(`debug_traceCall(callTracer) failed: ${sanitizeRevertReason((e && e.message) || e)}`);
      }
    }

    if (preOk || callOk) {
      supported = true;
      method = preOk && callOk ? 'debug_traceCall(prestate+call)' : preOk ? 'debug_traceCall(prestate)' : 'debug_traceCall(call)';
    }
  }

  if (!supported) {
    const msg = requireSimulation
      ? 'simulation: policy require_simulation is enabled, but this RPC does not support eth_simulateV1 or debug_traceCall.'
      : '';
    return {
      ok: !requireSimulation,
      supported: false,
      method: 'none',
      reverted: false,
      error: msg,
      warnings: [
        ...state.warnings,
        'RPC does not support eth_simulateV1 or debug_traceCall; state-diff verification unavailable.',
      ],
      diff: null,
    };
  }

  if (state.reverted) {
    return {
      ok: false,
      supported: true,
      method,
      reverted: true,
      error: `simulation: Kernel call reverted during ${method}${state.revertReason ? ` (${state.revertReason})` : ''}.`,
      warnings: state.warnings,
      diff: null,
    };
  }

  const diff = finalizeDiff(kernel, state);

  if (opts.policy) {
    const polErr = verifyDiffAgainstPolicy(diff, op, opts.policy);
    if (polErr) {
      return { ok: false, supported: true, method, reverted: false, error: polErr, warnings: state.warnings, diff };
    }
  }

  if (opts.intent) {
    const intentErr = verifyDiffAgainstIntent(diff, opts.intent);
    if (intentErr) {
      return { ok: false, supported: true, method, reverted: false, error: intentErr, warnings: state.warnings, diff };
    }
  }

  return { ok: true, supported: true, method, reverted: false, error: '', warnings: state.warnings, diff };
}

export function formatStateDiffSummary(sim) {
  if (!sim) return '';
  if (sim.skipped) return 'State-diff simulation skipped (session enable op).';
  if (!sim.supported) return 'State-diff simulation unavailable on this RPC (eth_simulateV1 / debug_traceCall unsupported).';
  if (!sim.ok) return `State-diff simulation FAILED (${sim.method}): ${sim.error}`;
  const d = sim.diff;
  const parts = [`State-diff verified (${sim.method}, hash ${d.stateDiffHash.slice(0, 14)}…)`];
  if (d.kernelNativeOut > 0n) parts.push(`kernel ETH out ${d.kernelNativeOut} wei`);
  for (const [tok, amt] of Object.entries(d.kernelErc20Out)) {
    parts.push(`token ${tok} out ${amt}`);
  }
  if (d.approvals.length) {
    parts.push(`${d.approvals.length} approval${d.approvals.length === 1 ? '' : 's'}`);
  }
  if (parts.length === 1) parts.push('no net asset outflows');
  return parts.join(' · ');
}

// --- EIP-7702 Recipient Policy Gate ---

/**
 * Parse an EIP-7702 delegation designator (`0xef0100` + 20-byte address).
 * Returns the lowercased delegate address, `'malformed'` if `0xef0100` with wrong length, or `''`.
 */
export function parseEip7702Delegate(code) {
  const s = String(code || '').trim();
  if (!is7702(s)) return '';
  const m = /^0xef0100([0-9a-f]{40})$/i.exec(s);
  return m ? '0x' + m[1].toLowerCase() : 'malformed';
}

/**
 * Extract all unique recipient / target / spender addresses touched by a Kernel execute/executeBatch UserOp.
 */
export function extractRecipientAddresses(callData) {
  const addrs = new Set();
  let decoded;
  try {
    decoded = decodeCallData(callData);
  } catch {
    return [];
  }
  function walk(calls, depth) {
    for (const c of calls || []) {
      if (isAddress(c.to)) addrs.add(c.to.toLowerCase());
      let inner;
      try {
        inner = decodeKnownInnerCall(c.data, depth);
      } catch {
        continue;
      }
      if (inner.kind === 'transfer' && isAddress(inner.to)) addrs.add(inner.to.toLowerCase());
      else if ((inner.kind === 'approve' || inner.kind === 'increaseAllowance') && isAddress(inner.spender)) {
        addrs.add(inner.spender.toLowerCase());
      } else if (inner.kind === 'transferFrom' && isAddress(inner.to)) addrs.add(inner.to.toLowerCase());
      else if (inner.kind === 'permit' && isAddress(inner.spender)) addrs.add(inner.spender.toLowerCase());
      else if (inner.kind === 'withdrawTo' && isAddress(inner.to)) addrs.add(inner.to.toLowerCase());
      else if (inner.kind === 'nested' && inner.nested && Array.isArray(inner.nested.calls)) {
        walk(inner.nested.calls, depth + 1);
      }
    }
  }
  walk(decoded.calls, 0);
  return [...addrs];
}

/**
 * Inspect all recipient/target addresses via eth_getCode for EIP-7702 delegation designators
 * and enforce policy.deny_eip7702_recipients / policy.allow_eip7702_delegates.
 */
export async function checkEip7702Recipients(op, policy, opts = {}) {
  if (!policy || !policy.deny_eip7702_recipients) {
    return { ok: true, checked: [], delegated: [], error: '' };
  }
  const rpcUrl = opts.rpcUrl || getRpcUrl();
  const rpc = opts.jrpcFn || jrpc;
  const allowDelegates = new Set((policy.allow_eip7702_delegates || []).map((a) => String(a).toLowerCase()));
  const recipients = extractRecipientAddresses(op.callData);
  const delegated = [];

  for (const addr of recipients) {
    const code = await rpc(rpcUrl, 'eth_getCode', [addr, 'latest'], 8000);
    const delegate = parseEip7702Delegate(code);
    if (!delegate) continue;
    delegated.push({ recipient: addr, delegate });
    if (delegate === 'malformed' || !allowDelegates.has(delegate)) {
      return {
        ok: false,
        checked: recipients,
        delegated,
        error: `policy: recipient ${addr} has an EIP-7702 delegation designator (delegate ${delegate}), blocked by deny_eip7702_recipients.`,
      };
    }
  }

  return { ok: true, checked: recipients, delegated, error: '' };
}
