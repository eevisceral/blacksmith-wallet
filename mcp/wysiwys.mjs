/**
 * Tamper-proof WYSIWYS (What-You-See-Is-What-You-Sign) intent summary engine.
 * Derives a deterministic canonical human-readable summary directly from decoded
 * calldata, simulation state diffs, gas/paymaster bounds, and optional DAG plan
 * graph, then binds it to a cryptographic SHA-256 summaryHash.
 * Zero npm dependencies.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { hashUserOp, isAddress } from '../onchain-ui/kernel.mjs';
import { CHAINS } from '../onchain-ui/chains.mjs';
import { fmtAmt } from '../onchain-ui/util.mjs';
import { canonicalJson } from './policy.mjs';
import { decodeCallData, decodeKnownInnerCall } from './tools-decode.mjs';
import { parsePaymasterAndData, requiredPrefundV06 } from './paymaster.mjs';
import { sanitizeChainString } from './taint.mjs';

export const WYSIWYS_VERSION = 1;
export const WYSIWYS_DOMAIN = 'blacksmith-wysiwys-v1\n';

const HASH32_RE = /^0x[0-9a-f]{64}$/i;

function stripHex(h) {
  return String(h || '')
    .replace(/^0x/i, '')
    .toLowerCase();
}

function toBigIntStr(v) {
  if (v == null || v === '') return '0';
  return BigInt(v).toString();
}

function normAddr(a) {
  const s = String(a || '').trim().toLowerCase();
  return isAddress(s) ? s : '';
}

function sortStringMap(obj) {
  if (!obj || typeof obj !== 'object') return {};
  const out = {};
  for (const k of Object.keys(obj).sort()) {
    const v = obj[k];
    if (v == null) continue;
    out[k.toLowerCase()] = typeof v === 'bigint' ? v.toString() : String(v);
  }
  return out;
}

/**
 * Deterministically decode Kernel execute / executeBatch calldata into canonical call legs.
 */
export function summarizeDecodedCallsForWysiwys(callData) {
  const hexData = String(callData || '0x').trim();
  if (!/^0x([0-9a-fA-F]{2})*$/.test(hexData)) {
    throw new Error('wysiwys: callData must be valid 0x-hex.');
  }
  let decoded;
  try {
    decoded = decodeCallData(hexData);
  } catch (e) {
    return [
      {
        index: 0,
        kind: 'undecoded',
        to: '',
        value_wei: '0',
        selector: hexData.length >= 10 ? hexData.slice(0, 10).toLowerCase() : '0x',
        data_bytes: stripHex(hexData).length / 2,
        decode_error: sanitizeChainString((e && e.message) || 'decode failed', { maxLen: 120 }),
      },
    ];
  }

  if (decoded.kind === 'other') {
    return [
      {
        index: 0,
        kind: 'raw_outer',
        to: '',
        value_wei: '0',
        selector: String(decoded.selector || '0x').toLowerCase(),
        data_bytes: stripHex(hexData).length / 2,
      },
    ];
  }

  const out = [];
  function walk(calls, depth) {
    for (const c of calls || []) {
      const to = String(c.to || '').toLowerCase();
      const valueWei = BigInt(c.value || 0n).toString();
      const dataHex = String(c.data || '0x').toLowerCase();
      const dataBytes = stripHex(dataHex).length / 2;
      const base = {
        index: out.length,
        to,
        value_wei: valueWei,
        data_bytes: dataBytes,
      };
      let inner;
      try {
        inner = decodeKnownInnerCall(dataHex, depth);
      } catch {
        out.push({
          ...base,
          kind: 'raw',
          selector: dataHex.length >= 10 ? dataHex.slice(0, 10) : '0x',
        });
        continue;
      }

      if (inner.kind === 'empty') {
        out.push({ ...base, kind: 'native_transfer' });
      } else if (inner.kind === 'transfer') {
        out.push({
          ...base,
          kind: 'erc20_transfer',
          recipient: String(inner.to).toLowerCase(),
          amount: BigInt(inner.amount).toString(),
        });
      } else if (inner.kind === 'approve' || inner.kind === 'increaseAllowance') {
        out.push({
          ...base,
          kind: inner.kind,
          spender: String(inner.spender).toLowerCase(),
          amount: BigInt(inner.amount).toString(),
        });
      } else if (inner.kind === 'transferFrom') {
        out.push({
          ...base,
          kind: 'erc20_transferFrom',
          from: String(inner.from).toLowerCase(),
          recipient: String(inner.to).toLowerCase(),
          amount: BigInt(inner.amount).toString(),
        });
      } else if (inner.kind === 'permit') {
        out.push({
          ...base,
          kind: 'erc20_permit',
          owner: String(inner.owner).toLowerCase(),
          spender: String(inner.spender).toLowerCase(),
          amount: BigInt(inner.amount).toString(),
        });
      } else if (inner.kind === 'withdrawTo') {
        out.push({
          ...base,
          kind: 'ep_withdrawTo',
          recipient: String(inner.to).toLowerCase(),
          amount: BigInt(inner.amount).toString(),
        });
      } else if (inner.kind === 'nested' && inner.nested && Array.isArray(inner.nested.calls)) {
        walk(inner.nested.calls, depth + 1);
      } else {
        out.push({
          ...base,
          kind: inner.kind || 'raw',
          selector: String(inner.selector || (dataHex.length >= 10 ? dataHex.slice(0, 10) : '0x')).toLowerCase(),
        });
      }
    }
  }
  walk(decoded.calls, 0);
  return out;
}

/**
 * Normalize either a simulateStateDiff() response, a raw diff object, or a compact
 * approval simulation_diff into a deterministic canonical object.
 */
export function normalizeSimulationDiffForWysiwys(simulationDiff) {
  if (!simulationDiff || typeof simulationDiff !== 'object') {
    return {
      supported: false,
      method: 'none',
      state_diff_hash: '',
      kernel_native_out_wei: '0',
      kernel_native_in_wei: '0',
      kernel_erc20_out: {},
      kernel_erc20_in: {},
      approvals: [],
      recipients: {},
    };
  }

  // Full simulateStateDiff() output has { supported, method, diff }.
  const isWrapper = 'diff' in simulationDiff || 'supported' in simulationDiff;
  const supported = isWrapper ? Boolean(simulationDiff.supported) : true;
  const method = String(simulationDiff.method || (supported ? 'simulated' : 'none'));
  const d = isWrapper ? simulationDiff.diff || simulationDiff : simulationDiff;

  if (!supported || (!d.stateDiffHash && !d.state_diff_hash && !d.kernelNativeOut && !d.kernel_native_out_wei)) {
    return {
      supported: Boolean(supported && (d.stateDiffHash || d.state_diff_hash)),
      method,
      state_diff_hash: String(d.stateDiffHash || d.state_diff_hash || '').toLowerCase(),
      kernel_native_out_wei: '0',
      kernel_native_in_wei: '0',
      kernel_erc20_out: {},
      kernel_erc20_in: {},
      approvals: [],
      recipients: {},
    };
  }

  const rawApprovals = Array.isArray(d.approvals) ? d.approvals : [];
  const approvals = rawApprovals
    .map((a) => ({
      token: String(a.token || '').toLowerCase(),
      spender: String(a.spender || '').toLowerCase(),
      value: toBigIntStr(a.value),
    }))
    .sort((a, b) => (a.token + a.spender + a.value).localeCompare(b.token + b.spender + b.value));

  const recipients = {};
  if (d.recipients && typeof d.recipients === 'object') {
    for (const addr of Object.keys(d.recipients).sort()) {
      const r = d.recipients[addr] || {};
      recipients[addr.toLowerCase()] = {
        native_wei: toBigIntStr(r.native ?? r.native_wei),
        deposit_wei: toBigIntStr(r.deposit ?? r.deposit_wei),
        erc20: sortStringMap(r.erc20),
      };
    }
  }

  return {
    supported: true,
    method,
    state_diff_hash: String(d.stateDiffHash || d.state_diff_hash || '').toLowerCase(),
    kernel_native_out_wei: toBigIntStr(d.kernelNativeOut ?? d.kernel_native_out_wei),
    kernel_native_in_wei: toBigIntStr(d.kernelNativeIn ?? d.kernel_native_in_wei),
    kernel_erc20_out: sortStringMap(d.kernelErc20Out ?? d.kernel_erc20_out),
    kernel_erc20_in: sortStringMap(d.kernelErc20In ?? d.kernel_erc20_in),
    approvals,
    recipients,
  };
}

/**
 * Normalize optional DAG plan graph context for binding into the WYSIWYS summary.
 */
export function normalizePlanGraphForWysiwys(planGraph) {
  if (!planGraph || typeof planGraph !== 'object') return null;
  const dependsOn = Array.isArray(planGraph.depends_on)
    ? [...new Set(planGraph.depends_on.map((s) => String(s).trim()).filter(Boolean))].sort()
    : [];
  return {
    plan_id: String(planGraph.plan_id || '').trim(),
    plan_hash: String(planGraph.plan_hash || '').trim().toLowerCase(),
    step_id: String(planGraph.step_id || '').trim(),
    step_index: Number.isInteger(planGraph.step_index) ? planGraph.step_index : Number(planGraph.step_index || 0),
    total_steps: Number.isInteger(planGraph.total_steps) ? planGraph.total_steps : Number(planGraph.total_steps || 1),
    depends_on: dependsOn,
    preconditions_count: Number(planGraph.preconditions_count || 0),
    aggregate_native_wei: toBigIntStr(planGraph.aggregate_native_wei),
    aggregate_gas_wei: toBigIntStr(planGraph.aggregate_gas_wei),
    aggregate_erc20: sortStringMap(planGraph.aggregate_erc20),
  };
}

function formatCallLine(c, idx, symbol) {
  const n = idx + 1;
  if (c.kind === 'native_transfer') {
    const val = BigInt(c.value_wei);
    return `Action ${n}: Send ${fmtAmt(val, 18, symbol, Infinity)} (${c.value_wei} wei) -> ${c.to}`;
  }
  if (c.kind === 'erc20_transfer') {
    return `Action ${n}: ERC-20 transfer ${c.amount} base units of ${c.to} -> ${c.recipient}`;
  }
  if (c.kind === 'approve' || c.kind === 'increaseAllowance') {
    return `Action ${n}: ERC-20 ${c.kind} ${c.amount} base units of ${c.to} to spender ${c.spender}`;
  }
  if (c.kind === 'erc20_transferFrom') {
    return `Action ${n}: ERC-20 transferFrom ${c.amount} base units of ${c.to} (${c.from} -> ${c.recipient})`;
  }
  if (c.kind === 'erc20_permit') {
    return `Action ${n}: ERC-20 permit ${c.amount} base units of ${c.to} (owner ${c.owner}, spender ${c.spender})`;
  }
  if (c.kind === 'ep_withdrawTo') {
    const val = BigInt(c.amount);
    return `Action ${n}: EntryPoint withdrawTo ${fmtAmt(val, 18, symbol, Infinity)} (${c.amount} wei) -> ${c.recipient}`;
  }
  return `Action ${n}: Contract call ${c.to || '(outer)'} selector=${c.selector || '0x'} value=${c.value_wei} wei (${c.data_bytes} bytes)`;
}

function renderSummaryLines(payload) {
  const symbol = payload.chain_id === 137 ? 'POL' : 'ETH';
  const chainInfo = payload.chain_id != null && CHAINS[payload.chain_id] ? CHAINS[payload.chain_id] : null;
  const chainLabel = chainInfo
    ? `${chainInfo.name} (${payload.chain_id})`
    : payload.chain_id != null
      ? `Chain ${payload.chain_id}`
      : 'Chain unspecified';

  const lines = [
    `WYSIWYS Intent Summary (v${payload.version})`,
    `Chain: ${chainLabel}`,
    `Account: ${payload.sender} (nonce ${payload.nonce})`,
    ...(payload.user_op_hash ? [`UserOpHash: ${payload.user_op_hash}`] : []),
    `InitCode: ${payload.init_code_set ? 'SET (non-empty)' : 'empty'}`,
  ];

  if (!payload.decoded_calls.length) {
    lines.push('Actions: none');
  } else {
    payload.decoded_calls.forEach((c, i) => lines.push(formatCallLine(c, i, symbol)));
  }

  const sim = payload.simulation;
  if (sim.supported) {
    const parts = [`method=${sim.method}`];
    if (sim.state_diff_hash) parts.push(`diffHash=${sim.state_diff_hash}`);
    if (BigInt(sim.kernel_native_out_wei) > 0n) parts.push(`${symbol} out=${sim.kernel_native_out_wei} wei`);
    if (BigInt(sim.kernel_native_in_wei) > 0n) parts.push(`${symbol} in=${sim.kernel_native_in_wei} wei`);
    for (const [tok, amt] of Object.entries(sim.kernel_erc20_out)) {
      parts.push(`ERC20 out ${tok}=${amt}`);
    }
    for (const [tok, amt] of Object.entries(sim.kernel_erc20_in)) {
      parts.push(`ERC20 in ${tok}=${amt}`);
    }
    if (sim.approvals.length) {
      parts.push(
        `approvals=[${sim.approvals.map((a) => `${a.token}:${a.spender}=${a.value}`).join(', ')}]`,
      );
    }
    lines.push(`Simulation: ${parts.join(' | ')}`);
  } else {
    lines.push('Simulation: unavailable (no trace/simulate state diff)');
  }

  const gb = payload.gas_bounds;
  const prefund = BigInt(gb.required_prefund_wei);
  const maxFee = BigInt(gb.max_fee_per_gas_wei);
  const maxPrio = BigInt(gb.max_priority_fee_per_gas_wei);
  lines.push(
    `Gas Bounds: prefund=${gb.required_prefund_wei} wei (${fmtAmt(prefund, 18, symbol, Infinity)}) | callGas=${gb.call_gas_limit} | verGas=${gb.verification_gas_limit} | preVerGas=${gb.pre_verification_gas} | maxFee=${fmtAmt(maxFee, 9, 'gwei', Infinity)} | priority=${fmtAmt(maxPrio, 9, 'gwei', Infinity)}`,
  );

  const pm = payload.paymaster;
  lines.push(
    pm.enabled
      ? `Paymaster: ${pm.address} (${pm.data_bytes} data bytes)`
      : 'Paymaster: none (direct EOA EntryPoint.handleOps)',
  );

  if (payload.plan_graph) {
    const pg = payload.plan_graph;
    lines.push(
      `DAG Plan: ${pg.plan_id} step=${pg.step_id} (${pg.step_index + 1}/${pg.total_steps}) depends_on=[${pg.depends_on.join(', ')}] preconditions=${pg.preconditions_count} planHash=${pg.plan_hash}`,
    );
    const ercParts = Object.entries(pg.aggregate_erc20).map(([t, v]) => `${t}=${v}`);
    lines.push(
      `DAG Aggregate: native=${pg.aggregate_native_wei} wei | gas=${pg.aggregate_gas_wei} wei${ercParts.length ? ` | erc20={${ercParts.join(', ')}}` : ''}`,
    );
  }

  return lines;
}

/**
 * Constant-time comparison for 32-byte 0x-hex SHA-256 summary hashes.
 */
export function summaryHashesEqual(a, b) {
  const sa = String(a || '').trim().toLowerCase();
  const sb = String(b || '').trim().toLowerCase();
  if (!HASH32_RE.test(sa) || !HASH32_RE.test(sb)) return false;
  return timingSafeEqual(Buffer.from(sa, 'utf8'), Buffer.from(sb, 'utf8'));
}

/**
 * Build a deterministic, canonical WYSIWYS intent summary and its SHA-256 summaryHash.
 */
export function buildWysiwysSummary({
  userOp,
  chainId = null,
  userOpHash = '',
  simulationDiff = null,
  planGraph = null,
  stateBlockNumber = null,
} = {}) {
  if (!userOp || typeof userOp !== 'object') {
    throw new Error('wysiwys: userOp object is required.');
  }
  const sender = normAddr(userOp.sender);
  if (!sender) throw new Error('wysiwys: userOp.sender must be a valid address.');

  const callGasLimit = BigInt(userOp.callGasLimit ?? 0n);
  const verificationGasLimit = BigInt(userOp.verificationGasLimit ?? 0n);
  const preVerificationGas = BigInt(userOp.preVerificationGas ?? 0n);
  const maxFeePerGas = BigInt(userOp.maxFeePerGas ?? 0n);
  const maxPriorityFeePerGas = BigInt(userOp.maxPriorityFeePerGas ?? 0n);
  const nonce = BigInt(userOp.nonce ?? 0n);
  const initCode = String(userOp.initCode || '0x');
  const callData = String(userOp.callData || '0x');
  const paymasterAndData = String(userOp.paymasterAndData || '0x');

  const cid = chainId != null ? Number(chainId) : null;
  let resolvedHash = String(userOpHash || '').trim().toLowerCase();
  if (!resolvedHash && cid != null && Number.isInteger(cid) && cid > 0) {
    try {
      resolvedHash = hashUserOp(
        {
          sender,
          nonce,
          initCode,
          callData,
          callGasLimit,
          verificationGasLimit,
          preVerificationGas,
          maxFeePerGas,
          maxPriorityFeePerGas,
          paymasterAndData,
          signature: '0x',
        },
        cid,
      ).toLowerCase();
    } catch {
      resolvedHash = '';
    }
  }

  const prefund = requiredPrefundV06(userOp);
  const pm = parsePaymasterAndData(paymasterAndData);
  const decodedCalls = summarizeDecodedCallsForWysiwys(callData);
  const simulation = normalizeSimulationDiffForWysiwys(simulationDiff);
  const normalizedPlan = normalizePlanGraphForWysiwys(planGraph);

  const canonicalPayload = {
    version: WYSIWYS_VERSION,
    chain_id: cid,
    user_op_hash: resolvedHash,
    sender,
    nonce: nonce.toString(),
    init_code_set: stripHex(initCode).length > 0,
    decoded_calls: decodedCalls,
    simulation,
    gas_bounds: {
      call_gas_limit: callGasLimit.toString(),
      verification_gas_limit: verificationGasLimit.toString(),
      pre_verification_gas: preVerificationGas.toString(),
      max_fee_per_gas_wei: maxFeePerGas.toString(),
      max_priority_fee_per_gas_wei: maxPriorityFeePerGas.toString(),
      required_prefund_wei: prefund.toString(),
    },
    paymaster: {
      enabled: Boolean(pm.hasPaymaster),
      address: pm.hasPaymaster ? String(pm.paymaster).toLowerCase() : '',
      data_bytes: Number(pm.dataBytes || 0),
    },
    plan_graph: normalizedPlan,
    state_block_number: stateBlockNumber != null ? Number(stateBlockNumber) : null,
  };

  const summaryLines = renderSummaryLines(canonicalPayload);
  const summaryText = summaryLines.join('\n');
  const summaryHash =
    '0x' +
    createHash('sha256')
      .update(
        WYSIWYS_DOMAIN + canonicalJson({ payload: canonicalPayload, summary_lines: summaryLines }),
        'utf8',
      )
      .digest('hex');

  return {
    version: WYSIWYS_VERSION,
    summaryHash,
    summaryText,
    summaryLines,
    canonicalPayload,
  };
}

/**
 * Verify that an expected SHA-256 summaryHash matches the deterministically
 * recomputed WYSIWYS summary for the given UserOp, simulation diff, and plan graph.
 * Fails closed on any mismatch or malformed hash.
 */
export function verifyWysiwysSummary(expectedSummaryHash, buildArgs) {
  const expected = String(expectedSummaryHash || '').trim().toLowerCase();
  if (!HASH32_RE.test(expected)) {
    return {
      ok: false,
      expected,
      computed: '',
      summary: null,
      error: 'WYSIWYS_TAMPER: expected summaryHash must be a 32-byte 0x-hex SHA-256 digest.',
    };
  }
  const summary = buildWysiwysSummary(buildArgs);
  if (!summaryHashesEqual(expected, summary.summaryHash)) {
    return {
      ok: false,
      expected,
      computed: summary.summaryHash,
      summary,
      error: `WYSIWYS_TAMPER: summaryHash mismatch (expected ${expected}, computed ${summary.summaryHash}) — approved intent does not match the UserOp being signed.`,
    };
  }
  return {
    ok: true,
    expected,
    computed: summary.summaryHash,
    summary,
    error: '',
  };
}
