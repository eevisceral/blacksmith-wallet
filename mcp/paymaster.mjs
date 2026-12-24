/**
 * Policy-bounded optional ERC-4337 Paymaster parser, allowlist/sponsorship
 * validator, and on-chain code/deposit verifier.
 *
 * Off by default (direct EOA EntryPoint.handleOps remains the default walkaway path).
 * Non-empty paymasterAndData is strictly rejected unless owner-signed policy.json
 * sets paymaster_policy.enabled = true and explicitly allowlists the paymaster
 * with validity window and sponsorship bounds. Zero npm dependencies.
 */
import {
  ENTRY_POINT,
  ZERO_ADDR,
  encodeBalanceOf,
  hasCode,
  isAddress,
  requiredPrefund,
} from '../onchain-ui/kernel.mjs';
import { call as rpcCall, getRpcUrl, jrpc as rpcJrpc } from '../onchain-ui/rpc.mjs';
import { word } from '../onchain-ui/util.mjs';
import { aggregateWindow } from './spend-ledger.mjs';

function stripHex(h) {
  return String(h || '')
    .replace(/^0x/i, '')
    .toLowerCase();
}

function bi(v) {
  if (v == null || v === '') return 0n;
  return BigInt(v);
}

/**
 * Parse ERC-4337 paymasterAndData (v0.6: paymaster(20) || data,
 * v0.7: paymaster(20) || verificationGasLimit(16) || postOpGasLimit(16) || data).
 */
export function parsePaymasterAndData(paymasterAndData) {
  const raw = String(paymasterAndData || '0x').trim();
  if (!/^0x([0-9a-fA-F]{2})*$/.test(raw)) {
    return { error: 'paymasterAndData must be valid even-length 0x-hex.' };
  }
  const clean = stripHex(raw);
  if (!clean) {
    return {
      error: '',
      hasPaymaster: false,
      paymaster: '',
      data: '0x',
      dataBytes: 0,
      totalBytes: 0,
      raw: '0x',
    };
  }
  if (clean.length < 40) {
    return { error: 'paymasterAndData is shorter than a 20-byte paymaster address.' };
  }
  const paymaster = '0x' + clean.slice(0, 40);
  if (!isAddress(paymaster) || paymaster === ZERO_ADDR) {
    return { error: 'paymasterAndData contains an invalid or zero paymaster address.' };
  }
  const dataHex = clean.slice(40);
  return {
    error: '',
    hasPaymaster: true,
    paymaster,
    data: '0x' + dataHex,
    dataBytes: dataHex.length / 2,
    totalBytes: clean.length / 2,
    raw: '0x' + clean,
  };
}

export function findAllowedPaymaster(paymasterAddr, paymasterPolicy) {
  if (!paymasterPolicy || !Array.isArray(paymasterPolicy.allow_paymasters)) return null;
  const want = String(paymasterAddr || '').toLowerCase();
  return (
    paymasterPolicy.allow_paymasters.find((entry) => entry && String(entry.address || '').toLowerCase() === want) ||
    null
  );
}

function checkValidityWindow(spec, nowSec, label) {
  if (!spec) return '';
  if (spec.valid_after != null && nowSec < Number(spec.valid_after)) {
    return `policy: ${label} is not valid until ${spec.valid_after} (now ${nowSec}).`;
  }
  if (spec.valid_until != null && nowSec > Number(spec.valid_until)) {
    return `policy: ${label} expired at ${spec.valid_until} (now ${nowSec}).`;
  }
  return '';
}

// EntryPoint v0.6 reserves up to two postOp attempts for a paymaster.
export function requiredPrefundV06(op) {
  const multiplier = parsePaymasterAndData(op.paymasterAndData).hasPaymaster ? 3n : 1n;
  return requiredPrefund(
    bi(op.callGasLimit), bi(op.verificationGasLimit) * multiplier,
    bi(op.preVerificationGas), bi(op.maxFeePerGas),
  );
}

function checkSponsorWindows(activeEntries, paymaster, prefund, windows, now, label) {
  if (!windows || !activeEntries) return '';
  for (const [durKey, win] of Object.entries(windows)) {
    if (win.limit == null) continue;
    const agg = aggregateWindow(activeEntries, { now, windowMs: win.seconds * 1000 });
    const prev = paymaster
      ? ((agg.byPaymaster && agg.byPaymaster[paymaster] && agg.byPaymaster[paymaster].gasWei) || 0n)
      : (agg.paymasterGasWei || 0n);
    if (prev + prefund > win.limit) {
      return `policy: rolling ${durKey} ${label} sponsorship ${prev + prefund} wei exceeds cap ${win.limit} wei.`;
    }
  }
  return '';
}

/**
 * Validate a UserOp's paymasterAndData against Policy Engine v2 `paymaster_policy`.
 * Fail-closed when paymaster_policy is absent or disabled.
 */
export function validatePaymasterPolicy(op, policy, { now = Date.now(), prefund = null, activeEntries = null } = {}) {
  const parsed = parsePaymasterAndData(op && op.paymasterAndData);
  if (parsed.error) {
    return { ok: false, hasPaymaster: false, paymaster: '', sponsoredWei: 0n, error: `policy: ${parsed.error}` };
  }
  if (!parsed.hasPaymaster) {
    return { ok: true, hasPaymaster: false, paymaster: '', sponsoredWei: 0n, error: '' };
  }

  const pmPol = policy && policy.paymaster_policy;
  if (!pmPol || pmPol.enabled !== true) {
    return {
      ok: false,
      hasPaymaster: true,
      paymaster: parsed.paymaster,
      sponsoredWei: 0n,
      error:
        'policy: paymasterAndData is disabled by default (direct EOA handleOps is default). Enable paymaster_policy and allowlist the paymaster in owner-signed policy.json.',
    };
  }

  const entry = findAllowedPaymaster(parsed.paymaster, pmPol);
  if (!entry) {
    return {
      ok: false,
      hasPaymaster: true,
      paymaster: parsed.paymaster,
      sponsoredWei: 0n,
      error: `policy: paymaster ${parsed.paymaster} is not in paymaster_policy.allow_paymasters.`,
    };
  }

  const nowSec = Math.floor(Number(now) / 1000);
  const globalWinErr = checkValidityWindow(pmPol, nowSec, 'paymaster_policy');
  if (globalWinErr) {
    return { ok: false, hasPaymaster: true, paymaster: parsed.paymaster, sponsoredWei: 0n, error: globalWinErr };
  }
  const entryWinErr = checkValidityWindow(entry, nowSec, `paymaster ${parsed.paymaster}`);
  if (entryWinErr) {
    return { ok: false, hasPaymaster: true, paymaster: parsed.paymaster, sponsoredWei: 0n, error: entryWinErr };
  }

  if (pmPol.max_paymaster_data_bytes != null && parsed.dataBytes > pmPol.max_paymaster_data_bytes) {
    return {
      ok: false,
      hasPaymaster: true,
      paymaster: parsed.paymaster,
      sponsoredWei: 0n,
      error: `policy: paymasterAndData payload (${parsed.dataBytes} bytes) exceeds max_paymaster_data_bytes (${pmPol.max_paymaster_data_bytes}).`,
    };
  }

  const opPrefund = prefund != null ? BigInt(prefund) : requiredPrefundV06(op);

  const effectivePerOpCap =
    pmPol.max_sponsor_wei_per_op != null && entry.max_sponsor_wei_per_op != null
      ? pmPol.max_sponsor_wei_per_op <= entry.max_sponsor_wei_per_op
        ? pmPol.max_sponsor_wei_per_op
        : entry.max_sponsor_wei_per_op
      : entry.max_sponsor_wei_per_op ?? pmPol.max_sponsor_wei_per_op ?? null;

  if (effectivePerOpCap != null && opPrefund > effectivePerOpCap) {
    return {
      ok: false,
      hasPaymaster: true,
      paymaster: parsed.paymaster,
      sponsoredWei: opPrefund,
      error: `policy: paymaster sponsorship ${opPrefund} wei exceeds max_sponsor_wei_per_op ${effectivePerOpCap} wei.`,
    };
  }

  if (pmPol.max_sponsor_wei_window) {
    for (const [durKey, win] of Object.entries(pmPol.max_sponsor_wei_window)) {
      if (win.limit != null && opPrefund > win.limit) {
        return {
          ok: false,
          hasPaymaster: true,
          paymaster: parsed.paymaster,
          sponsoredWei: opPrefund,
          error: `policy: paymaster sponsorship ${opPrefund} wei exceeds ${durKey} window cap ${win.limit} wei.`,
        };
      }
    }
  }
  if (entry.max_sponsor_wei_window) {
    for (const [durKey, win] of Object.entries(entry.max_sponsor_wei_window)) {
      if (win.limit != null && opPrefund > win.limit) {
        return {
          ok: false,
          hasPaymaster: true,
          paymaster: parsed.paymaster,
          sponsoredWei: opPrefund,
          error: `policy: paymaster ${parsed.paymaster} sponsorship ${opPrefund} wei exceeds ${durKey} window cap ${win.limit} wei.`,
        };
      }
    }
  }

  if (activeEntries) {
    const gErr = checkSponsorWindows(
      activeEntries,
      '',
      opPrefund,
      pmPol.max_sponsor_wei_window,
      now,
      'paymaster',
    );
    if (gErr) {
      return { ok: false, hasPaymaster: true, paymaster: parsed.paymaster, sponsoredWei: opPrefund, error: gErr };
    }
    const eErr = checkSponsorWindows(
      activeEntries,
      parsed.paymaster,
      opPrefund,
      entry.max_sponsor_wei_window,
      now,
      `paymaster ${parsed.paymaster}`,
    );
    if (eErr) {
      return { ok: false, hasPaymaster: true, paymaster: parsed.paymaster, sponsoredWei: opPrefund, error: eErr };
    }
  }

  return {
    ok: true,
    hasPaymaster: true,
    paymaster: parsed.paymaster,
    sponsoredWei: opPrefund,
    error: '',
  };
}

/**
 * Verify paymaster contract existence and EntryPoint deposit floor on-chain.
 */
export async function verifyPaymasterOnChain(
  paymaster,
  policy,
  { jrpcFn = null, callFn = null, entryPoint = ENTRY_POINT } = {},
) {
  const pmPol = policy && policy.paymaster_policy;
  if (!pmPol || pmPol.enabled !== true) {
    return { ok: false, codeBytes: 0, depositWei: 0n, error: 'policy: paymaster_policy is not enabled.' };
  }
  const addr = String(paymaster || '').toLowerCase();
  if (!isAddress(addr) || addr === ZERO_ADDR) {
    return { ok: false, codeBytes: 0, depositWei: 0n, error: 'policy: invalid paymaster address.' };
  }

  const doJrpc = jrpcFn || ((method, params) => rpcJrpc(getRpcUrl(), method, params, 8000));
  const doCall =
    callFn ||
    (jrpcFn
      ? (to, data) => jrpcFn('eth_call', [{ to, data }, 'latest'])
      : (to, data) => rpcCall(to, data));

  let codeBytes = 0;
  if (pmPol.require_paymaster_code !== false) {
    const code = await doJrpc('eth_getCode', [addr, 'latest']);
    if (!hasCode(code)) {
      return {
        ok: false,
        codeBytes: 0,
        depositWei: 0n,
        error: `policy: paymaster ${addr} has no deployed contract code on-chain.`,
      };
    }
    codeBytes = stripHex(code).length / 2;
  }

  let depositWei = 0n;
  if (pmPol.min_paymaster_deposit_wei != null) {
    const depHex = await doCall(entryPoint, encodeBalanceOf(addr));
    depositWei = word(depHex);
    if (depositWei < pmPol.min_paymaster_deposit_wei) {
      return {
        ok: false,
        codeBytes,
        depositWei,
        error: `policy: paymaster ${addr} EntryPoint deposit ${depositWei} wei is below min_paymaster_deposit_wei ${pmPol.min_paymaster_deposit_wei} wei.`,
      };
    }
  }

  return { ok: true, codeBytes, depositWei, error: '' };
}
