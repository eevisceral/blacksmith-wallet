/**
 * Strict Policy Engine v1 / v2 schema parser and validator.
 * Rejects unrecognized top-level keys in v2 (fail-closed). Zero npm dependencies.
 */
import { isAddress } from '../onchain-ui/kernel.mjs';
import { SUPPORTED_CHAIN_IDS } from '../onchain-ui/chains.mjs';
import { OP_TO_PARAM_CONDITION } from './session-merkle.mjs';
import { normalizeNamespace } from './namespace.mjs';
import { parseUsdToCents } from './global-budget.mjs';

const KNOWN_POLICY_KEYS = new Set([
  'version',
  'pq_delivery',
  'max_native_wei',
  'max_erc20',
  'allow_recipients',
  'require_dry_run_first',
  'allow_arbitrary_calls',
  'allow_unrestricted_session',
  'require_signed_policy',
  'windows',
  'rate_limits',
  'contracts',
  'recipient_tiers',
  'portfolio_caps',
  'gas_limits',
  'require_simulation',
  'require_intent_binding',
  'deny_eip7702_recipients',
  'allow_eip7702_delegates',
  'require_approval_above',
  'approval_ttl_seconds',
  'default_session_ttl_seconds',
  'max_session_ttl_seconds',
  'allow_perpetual_session',
  'circuit_breaker',
  'alerts',
  'namespaces',
  'paymaster_policy',
  'require_integrity_manifest',
  'delegation',
  'global_budget',
]);

const V2_ONLY_KEYS = new Set([
  'windows',
  'rate_limits',
  'contracts',
  'recipient_tiers',
  'portfolio_caps',
  'gas_limits',
  'require_simulation',
  'require_intent_binding',
  'deny_eip7702_recipients',
  'allow_eip7702_delegates',
  'require_approval_above',
  'approval_ttl_seconds',
  'default_session_ttl_seconds',
  'max_session_ttl_seconds',
  'allow_perpetual_session',
  'circuit_breaker',
  'alerts',
  'namespaces',
  'paymaster_policy',
  'require_integrity_manifest',
  'delegation',
  'global_budget',
]);

const KNOWN_NAMESPACE_KEYS = new Set([
  'label',
  'description',
  'max_native_wei',
  'max_erc20',
  'allow_recipients',
  'windows',
  'rate_limits',
  'contracts',
  'recipient_tiers',
  'gas_limits',
  'paymaster_policy',
  'require_approval_above',
  'allow_arbitrary_calls',
  'allow_unrestricted_session',
  'default_session_ttl_seconds',
  'max_session_ttl_seconds',
]);

const VALID_ACTIONS = new Set(['allow', 'approve', 'deny']);

function parseAction(raw, label) {
  if (raw == null || raw === '') return 'allow';
  const s = String(raw).trim().toLowerCase();
  if (!VALID_ACTIONS.has(s)) {
    throw new Error(`policy: ${label} "${raw}" must be allow, approve, or deny.`);
  }
  return s;
}

function parseApprovalThreshold(raw, label) {
  if (raw == null || raw === '') return null;
  if (typeof raw === 'string' || typeof raw === 'number' || typeof raw === 'bigint') {
    return {
      native_wei: parseNonNegBigInt(raw, `${label}.native_wei`),
      prefund_wei: null,
      erc20: {},
    };
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`policy: ${label} must be an object or non-negative integer wei threshold.`);
  }
  return {
    native_wei: parseNonNegBigInt(raw.native_wei, `${label}.native_wei`),
    prefund_wei: parseNonNegBigInt(raw.prefund_wei, `${label}.prefund_wei`),
    erc20: parseErc20Map(raw.erc20, `${label}.erc20`),
  };
}

export function parseDurationSeconds(dur) {
  const s = String(dur || '').trim().toLowerCase();
  const m = /^(\d+)(s|m|h|d)$/.exec(s);
  if (!m) throw new Error(`policy: invalid duration "${dur}" (use e.g. "60s", "15m", "1h", "24h", "7d").`);
  const n = Number(m[1]);
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error(`policy: duration "${dur}" must be positive.`);
  const mult = m[2] === 's' ? 1 : m[2] === 'm' ? 60 : m[2] === 'h' ? 3600 : 86400;
  return n * mult;
}

function parseNonNegBigInt(v, label) {
  if (v == null || v === '') return null;
  let b;
  try {
    b = BigInt(v);
  } catch {
    throw new Error(`policy: ${label} must be an integer string or number.`);
  }
  if (b < 0n) throw new Error(`policy: ${label} must be non-negative.`);
  return b;
}

function parsePosInt(v, label) {
  if (v == null || v === '') return null;
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`policy: ${label} must be a positive integer.`);
  return n;
}

function parseErc20Map(obj, label) {
  const out = {};
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (!isAddress(k)) throw new Error(`policy: ${label} contains invalid token address "${k}".`);
    out[k.toLowerCase()] = parseNonNegBigInt(v, `${label}[${k}]`);
  }
  return out;
}

function parseWindows(raw) {
  const out = {};
  if (!raw) return out;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: windows must be an object.');
  for (const [durKey, spec] of Object.entries(raw)) {
    const seconds = parseDurationSeconds(durKey);
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error(`policy: windows["${durKey}"] must be an object.`);
    }
    out[durKey] = {
      key: durKey,
      seconds,
      max_native_wei: parseNonNegBigInt(spec.max_native_wei, `windows.${durKey}.max_native_wei`),
      max_prefund_wei: parseNonNegBigInt(spec.max_prefund_wei, `windows.${durKey}.max_prefund_wei`),
      max_erc20: parseErc20Map(spec.max_erc20, `windows.${durKey}.max_erc20`),
    };
  }
  return out;
}

function parseRateBucket(raw, label) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`policy: ${label} must be an object.`);
  }
  const out = {};
  if (raw.max_ops_per_hour != null) out.max_ops_per_hour = parsePosInt(raw.max_ops_per_hour, `${label}.max_ops_per_hour`);
  if (raw.max_ops_per_day != null) out.max_ops_per_day = parsePosInt(raw.max_ops_per_day, `${label}.max_ops_per_day`);
  if (raw.min_seconds_between_ops != null) {
    out.min_seconds_between_ops = parsePosInt(raw.min_seconds_between_ops, `${label}.min_seconds_between_ops`);
  }
  if (raw.interval_seconds != null || raw.max_ops != null) {
    out.interval_seconds = parsePosInt(raw.interval_seconds, `${label}.interval_seconds`);
    out.max_ops = parsePosInt(raw.max_ops, `${label}.max_ops`);
  }
  return out;
}

function parseRateLimits(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: rate_limits must be an object.');
  const out = parseRateBucket(raw, 'rate_limits');
  if (raw.per_chain) {
    if (typeof raw.per_chain !== 'object' || Array.isArray(raw.per_chain)) {
      throw new Error('policy: rate_limits.per_chain must be an object.');
    }
    out.per_chain = {};
    for (const [cid, spec] of Object.entries(raw.per_chain)) {
      const n = Number(cid);
      if (!Number.isInteger(n) || n <= 0) throw new Error(`policy: invalid chainId "${cid}" in rate_limits.per_chain.`);
      out.per_chain[String(n)] = parseRateBucket(spec, `rate_limits.per_chain[${cid}]`);
    }
  }
  if (raw.per_session) {
    out.per_session = parseRateBucket(raw.per_session, 'rate_limits.per_session');
  }
  if (raw.custom) {
    if (!Array.isArray(raw.custom)) throw new Error('policy: rate_limits.custom must be an array.');
    out.custom = raw.custom.map((item, i) => {
      const b = parseRateBucket(item, `rate_limits.custom[${i}]`);
      if (!b.interval_seconds || !b.max_ops) {
        throw new Error(`policy: rate_limits.custom[${i}] requires interval_seconds and max_ops.`);
      }
      const scope = String(item.scope || 'global').toLowerCase();
      if (scope !== 'global' && scope !== 'chain' && scope !== 'session') {
        throw new Error(`policy: rate_limits.custom[${i}].scope must be global, chain, or session.`);
      }
      return { interval_seconds: b.interval_seconds, max_ops: b.max_ops, scope };
    });
  }
  return out;
}

function parseArgConstraint(arg, label) {
  if (!arg || typeof arg !== 'object' || Array.isArray(arg)) {
    throw new Error(`policy: ${label} must be an object.`);
  }
  const offset = Number(arg.offset);
  if (!Number.isInteger(offset) || offset < 0) {
    throw new Error(`policy: ${label}.offset must be a non-negative integer.`);
  }
  const type = arg.type ? String(arg.type).toLowerCase() : 'bytes32';
  if (type !== 'address' && type !== 'uint256' && type !== 'bytes32') {
    throw new Error(`policy: ${label}.type must be address, uint256, or bytes32.`);
  }
  const op = String(arg.op || '').toLowerCase();
  if (op !== 'in' && !(op in OP_TO_PARAM_CONDITION)) {
    throw new Error(`policy: ${label}.op "${arg.op}" must be eq, neq, gt, lt, gte, lte, or in.`);
  }
  const normOne = (val) => {
    if (type === 'address') {
      if (!isAddress(String(val || ''))) throw new Error(`policy: ${label} has invalid address "${val}".`);
      return String(val).toLowerCase();
    }
    if (type === 'uint256') {
      return parseNonNegBigInt(val, `${label}.value`).toString();
    }
    const s = String(val ?? '').trim();
    if (/^0x[0-9a-fA-F]{1,64}$/.test(s)) return '0x' + s.slice(2).toLowerCase().padStart(64, '0');
    return parseNonNegBigInt(s, `${label}.value`).toString();
  };
  if (op === 'in') {
    if (!Array.isArray(arg.value) || !arg.value.length) {
      throw new Error(`policy: ${label} with op "in" requires a non-empty array value.`);
    }
    return { offset, type, op, value: arg.value.map(normOne) };
  }
  return { offset, type, op, value: normOne(arg.value) };
}

function parseContracts(raw) {
  const out = {};
  if (!raw) return out;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: contracts must be an object.');
  for (const [addr, spec] of Object.entries(raw)) {
    if (!isAddress(addr)) throw new Error(`policy: contracts has invalid address "${addr}".`);
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error(`policy: contracts["${addr}"] must be an object.`);
    }
    const selectors = {};
    const rawSels = spec.selectors || {};
    if (typeof rawSels !== 'object' || Array.isArray(rawSels)) {
      throw new Error(`policy: contracts["${addr}"].selectors must be an object.`);
    }
    for (const [selKey, rule] of Object.entries(rawSels)) {
      const cleanSel = String(selKey).replace(/^0x/i, '').toLowerCase();
      if (!/^[0-9a-f]{8}$/.test(cleanSel)) {
        throw new Error(`policy: contracts["${addr}"].selectors has invalid 4-byte selector "${selKey}".`);
      }
      if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
        throw new Error(`policy: contracts["${addr}"].selectors["${selKey}"] must be an object.`);
      }
      const args = Array.isArray(rule.args)
        ? rule.args.map((a, i) => parseArgConstraint(a, `contracts[${addr}].selectors[${selKey}].args[${i}]`))
        : [];
      selectors[cleanSel] = {
        action: parseAction(rule.action, `contracts[${addr}].selectors[${selKey}].action`),
        max_value_wei: parseNonNegBigInt(rule.max_value_wei, `contracts[${addr}].selectors[${selKey}].max_value_wei`),
        args,
        execution_rule: rule.execution_rule || null,
      };
    }
    out[addr.toLowerCase()] = { selectors };
  }
  return out;
}

function parseRecipientTiers(raw) {
  if (!raw) return [];
  if (!Array.isArray(raw)) throw new Error('policy: recipient_tiers must be an array.');
  return raw.map((tier, i) => {
    if (!tier || typeof tier !== 'object' || Array.isArray(tier)) {
      throw new Error(`policy: recipient_tiers[${i}] must be an object.`);
    }
    if (!Array.isArray(tier.addresses) || !tier.addresses.length) {
      throw new Error(`policy: recipient_tiers[${i}].addresses must be a non-empty array.`);
    }
    const addresses = tier.addresses.map((a) => {
      if (!isAddress(a)) throw new Error(`policy: recipient_tiers[${i}] has invalid address "${a}".`);
      return String(a).toLowerCase();
    });
    const maxNativeWin = {};
    if (tier.max_native_window_wei) {
      for (const [dur, amt] of Object.entries(tier.max_native_window_wei)) {
        maxNativeWin[dur] = {
          seconds: parseDurationSeconds(dur),
          limit: parseNonNegBigInt(amt, `recipient_tiers[${i}].max_native_window_wei.${dur}`),
        };
      }
    }
    const maxErcWin = {};
    if (tier.max_erc20_window) {
      for (const [dur, tokMap] of Object.entries(tier.max_erc20_window)) {
        maxErcWin[dur] = {
          seconds: parseDurationSeconds(dur),
          tokens: parseErc20Map(tokMap, `recipient_tiers[${i}].max_erc20_window.${dur}`),
        };
      }
    }
    const rawThresh = tier.require_approval_above !== undefined ? tier.require_approval_above : tier.requires_approval_above;
    return {
      name: String(tier.name || `tier-${i}`),
      action: parseAction(tier.action, `recipient_tiers[${i}].action`),
      addresses,
      max_native_per_op_wei: parseNonNegBigInt(tier.max_native_per_op_wei, `recipient_tiers[${i}].max_native_per_op_wei`),
      max_native_window_wei: maxNativeWin,
      max_erc20_per_op: parseErc20Map(tier.max_erc20_per_op, `recipient_tiers[${i}].max_erc20_per_op`),
      max_erc20_window: maxErcWin,
      require_approval_above: parseApprovalThreshold(rawThresh, `recipient_tiers[${i}].require_approval_above`),
    };
  });
}

function parsePct(v, label) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0 || n > 100) {
    throw new Error(`policy: ${label} must be a number in (0, 100].`);
  }
  return n;
}

function parsePortfolioCaps(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: portfolio_caps must be an object.');
  const maxPctWindow = {};
  if (raw.max_pct_window) {
    for (const [dur, pct] of Object.entries(raw.max_pct_window)) {
      maxPctWindow[dur] = {
        seconds: parseDurationSeconds(dur),
        pct: parsePct(pct, `portfolio_caps.max_pct_window.${dur}`),
      };
    }
  }
  return {
    max_pct_per_op: raw.max_pct_per_op != null ? parsePct(raw.max_pct_per_op, 'portfolio_caps.max_pct_per_op') : null,
    max_pct_window: maxPctWindow,
    fail_closed: raw.fail_closed !== false,
  };
}

function parseGweiToWei(v, label) {
  if (v == null || v === '') return null;
  const s = String(v).trim();
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new Error(`policy: ${label} must be a non-negative decimal gwei value.`);
  const whole = BigInt(m[1]);
  const fracRaw = m[2] || '';
  if (fracRaw.length > 9) {
    throw new Error(`policy: ${label} cannot have more than 9 decimal places (wei precision).`);
  }
  const frac = BigInt(fracRaw.padEnd(9, '0'));
  return whole * 1_000_000_000n + frac;
}

function parseWeiWindowMap(raw, label) {
  const out = {};
  if (!raw) return out;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`policy: ${label} must be an object mapping durations to wei caps.`);
  }
  for (const [durKey, limit] of Object.entries(raw)) {
    const seconds = parseDurationSeconds(durKey);
    out[durKey] = {
      key: durKey,
      seconds,
      limit: parseNonNegBigInt(limit, `${label}.${durKey}`),
    };
  }
  return out;
}

function mergeWeiWindowMaps(a, b) {
  const out = { ...(a || {}) };
  for (const [durKey, spec] of Object.entries(b || {})) {
    if (!out[durKey]) {
      out[durKey] = spec;
    } else {
      out[durKey] = {
        key: durKey,
        seconds: spec.seconds,
        limit: minBigInt(out[durKey].limit, spec.limit),
      };
    }
  }
  return out;
}

function parseGasLimits(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: gas_limits must be an object.');
  const winA = parseWeiWindowMap(raw.max_gas_wei_window, 'gas_limits.max_gas_wei_window');
  const winB = parseWeiWindowMap(raw.max_gas_wei_per_window, 'gas_limits.max_gas_wei_per_window');
  const maxGasWindow = mergeWeiWindowMaps(winA, winB);
  const maxRelayerWindow = parseWeiWindowMap(raw.max_relayer_wei_window, 'gas_limits.max_relayer_wei_window');
  const maxPrioGweiWei = parseGweiToWei(raw.max_priority_fee_gwei, 'gas_limits.max_priority_fee_gwei');
  const maxBaseGweiWei = parseGweiToWei(raw.max_base_fee_gwei, 'gas_limits.max_base_fee_gwei');
  return {
    max_fee_per_gas_wei: parseNonNegBigInt(raw.max_fee_per_gas_wei, 'gas_limits.max_fee_per_gas_wei'),
    max_priority_fee_per_gas_wei: parseNonNegBigInt(raw.max_priority_fee_per_gas_wei, 'gas_limits.max_priority_fee_per_gas_wei'),
    max_prefund_wei: parseNonNegBigInt(raw.max_prefund_wei, 'gas_limits.max_prefund_wei'),
    max_gas_wei_per_op: parseNonNegBigInt(raw.max_gas_wei_per_op, 'gas_limits.max_gas_wei_per_op'),
    max_gas_wei_window: maxGasWindow,
    max_priority_fee_gwei: raw.max_priority_fee_gwei != null && raw.max_priority_fee_gwei !== '' ? String(raw.max_priority_fee_gwei).trim() : null,
    max_priority_fee_gwei_wei: maxPrioGweiWei,
    max_base_fee_gwei: raw.max_base_fee_gwei != null && raw.max_base_fee_gwei !== '' ? String(raw.max_base_fee_gwei).trim() : null,
    max_base_fee_gwei_wei: maxBaseGweiWei,
    max_relayer_wei_per_op: parseNonNegBigInt(raw.max_relayer_wei_per_op, 'gas_limits.max_relayer_wei_per_op'),
    max_relayer_wei_window: maxRelayerWindow,
    min_relayer_balance_wei: parseNonNegBigInt(raw.min_relayer_balance_wei, 'gas_limits.min_relayer_balance_wei'),
    max_reverted_gas_wei_per_hour: parseNonNegBigInt(
      raw.max_reverted_gas_wei_per_hour,
      'gas_limits.max_reverted_gas_wei_per_hour',
    ),
  };
}

function parsePaymasterPolicy(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('policy: paymaster_policy must be an object.');
  }
  const enabled = raw.enabled === true;
  const allowPaymasters = [];
  if (raw.allow_paymasters != null) {
    if (!Array.isArray(raw.allow_paymasters)) {
      throw new Error('policy: paymaster_policy.allow_paymasters must be an array.');
    }
    for (let i = 0; i < raw.allow_paymasters.length; i++) {
      const item = raw.allow_paymasters[i];
      if (typeof item === 'string') {
        if (!isAddress(item)) {
          throw new Error(`policy: paymaster_policy.allow_paymasters[${i}] has invalid address "${item}".`);
        }
        allowPaymasters.push({
          address: item.toLowerCase(),
          label: '',
          valid_after: null,
          valid_until: null,
          max_sponsor_wei_per_op: null,
          max_sponsor_wei_window: {},
        });
      } else if (item && typeof item === 'object' && !Array.isArray(item)) {
        if (!isAddress(String(item.address || ''))) {
          throw new Error(`policy: paymaster_policy.allow_paymasters[${i}].address is invalid.`);
        }
        const va = parseNonNegInt(item.valid_after, `paymaster_policy.allow_paymasters[${i}].valid_after`);
        const vu = parsePosInt(item.valid_until, `paymaster_policy.allow_paymasters[${i}].valid_until`);
        if (va != null && vu != null && vu < va) {
          throw new Error(`policy: paymaster_policy.allow_paymasters[${i}].valid_until must be >= valid_after.`);
        }
        allowPaymasters.push({
          address: String(item.address).toLowerCase(),
          label: item.label ? String(item.label) : '',
          valid_after: va,
          valid_until: vu,
          max_sponsor_wei_per_op: parseNonNegBigInt(
            item.max_sponsor_wei_per_op,
            `paymaster_policy.allow_paymasters[${i}].max_sponsor_wei_per_op`,
          ),
          max_sponsor_wei_window: parseWeiWindowMap(
            item.max_sponsor_wei_window,
            `paymaster_policy.allow_paymasters[${i}].max_sponsor_wei_window`,
          ),
        });
      } else {
        throw new Error(`policy: paymaster_policy.allow_paymasters[${i}] must be an address string or object.`);
      }
    }
  }
  const validAfter = parseNonNegInt(raw.valid_after, 'paymaster_policy.valid_after');
  const validUntil = parsePosInt(raw.valid_until, 'paymaster_policy.valid_until');
  if (validAfter != null && validUntil != null && validUntil < validAfter) {
    throw new Error('policy: paymaster_policy.valid_until must be >= valid_after.');
  }
  return {
    enabled,
    allow_paymasters: allowPaymasters,
    max_sponsor_wei_per_op: parseNonNegBigInt(raw.max_sponsor_wei_per_op, 'paymaster_policy.max_sponsor_wei_per_op'),
    max_sponsor_wei_window: parseWeiWindowMap(raw.max_sponsor_wei_window, 'paymaster_policy.max_sponsor_wei_window'),
    valid_after: validAfter,
    valid_until: validUntil,
    max_paymaster_data_bytes: parseNonNegInt(raw.max_paymaster_data_bytes, 'paymaster_policy.max_paymaster_data_bytes'),
    require_paymaster_code: raw.require_paymaster_code !== false,
    min_paymaster_deposit_wei: parseNonNegBigInt(
      raw.min_paymaster_deposit_wei,
      'paymaster_policy.min_paymaster_deposit_wei',
    ),
  };
}

export const DEFAULT_SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
export const MAX_SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;

function parseNonNegInt(v, label) {
  if (v == null || v === '') return null;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0) throw new Error(`policy: ${label} must be a non-negative integer.`);
  return n;
}

function parseCircuitBreaker(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: circuit_breaker must be an object.');
  return {
    enabled: raw.enabled !== false,
    denial_window_seconds:
      raw.denial_window_seconds != null ? parsePosInt(raw.denial_window_seconds, 'circuit_breaker.denial_window_seconds') : 300,
    throttle_policy_denials:
      raw.throttle_policy_denials != null ? parsePosInt(raw.throttle_policy_denials, 'circuit_breaker.throttle_policy_denials') : 3,
    max_policy_denials:
      raw.max_policy_denials != null ? parsePosInt(raw.max_policy_denials, 'circuit_breaker.max_policy_denials') : 5,
    sim_window_seconds:
      raw.sim_window_seconds != null ? parsePosInt(raw.sim_window_seconds, 'circuit_breaker.sim_window_seconds') : 600,
    max_sim_failures:
      raw.max_sim_failures != null ? parsePosInt(raw.max_sim_failures, 'circuit_breaker.max_sim_failures') : 5,
    throttle_consecutive_reverts:
      raw.throttle_consecutive_reverts != null
        ? parsePosInt(raw.throttle_consecutive_reverts, 'circuit_breaker.throttle_consecutive_reverts')
        : 3,
    max_consecutive_reverts:
      raw.max_consecutive_reverts != null ? parsePosInt(raw.max_consecutive_reverts, 'circuit_breaker.max_consecutive_reverts') : 5,
    velocity_window_seconds:
      raw.velocity_window_seconds != null ? parsePosInt(raw.velocity_window_seconds, 'circuit_breaker.velocity_window_seconds') : 60,
    throttle_ops_in_window:
      raw.throttle_ops_in_window != null ? parsePosInt(raw.throttle_ops_in_window, 'circuit_breaker.throttle_ops_in_window') : 8,
    max_ops_in_window:
      raw.max_ops_in_window != null ? parsePosInt(raw.max_ops_in_window, 'circuit_breaker.max_ops_in_window') : 12,
    max_native_wei_in_window: parseNonNegBigInt(
      raw.max_native_wei_in_window,
      'circuit_breaker.max_native_wei_in_window',
    ),
    new_recipient_window_seconds:
      raw.new_recipient_window_seconds != null
        ? parsePosInt(raw.new_recipient_window_seconds, 'circuit_breaker.new_recipient_window_seconds')
        : 300,
    throttle_new_recipients:
      raw.throttle_new_recipients != null ? parsePosInt(raw.throttle_new_recipients, 'circuit_breaker.throttle_new_recipients') : 4,
    max_new_recipients:
      raw.max_new_recipients != null ? parsePosInt(raw.max_new_recipients, 'circuit_breaker.max_new_recipients') : 6,
    throttle_cooldown_seconds:
      raw.throttle_cooldown_seconds != null
        ? parseNonNegInt(raw.throttle_cooldown_seconds, 'circuit_breaker.throttle_cooldown_seconds')
        : 60,
  };
}

function parseAlerts(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy: alerts must be an object.');
  const urls = [];
  if (raw.webhook_url != null && String(raw.webhook_url).trim()) {
    urls.push(String(raw.webhook_url).trim());
  }
  if (Array.isArray(raw.webhooks)) {
    for (const u of raw.webhooks) {
      if (typeof u === 'string' && u.trim()) urls.push(u.trim());
      else if (u && typeof u === 'object' && typeof u.url === 'string' && u.url.trim()) urls.push(u.url.trim());
      else throw new Error('policy: alerts.webhooks entries must be URL strings or { url } objects.');
    }
  }
  for (const u of urls) {
    if (!/^https?:\/\//i.test(u)) throw new Error(`policy: alert webhook URL "${u}" must start with http:// or https://.`);
  }
  return {
    webhooks: [...new Set(urls)],
    timeout_ms: raw.timeout_ms != null ? parsePosInt(raw.timeout_ms, 'alerts.timeout_ms') : 3000,
    events: Array.isArray(raw.events) ? raw.events.map((e) => String(e).trim().toUpperCase()).filter(Boolean) : null,
  };
}

function parseNamespaces(raw) {
  const out = {};
  if (!raw) return out;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('policy: namespaces must be an object mapping namespace IDs to sub-policy rules.');
  }
  for (const [rawId, spec] of Object.entries(raw)) {
    const id = normalizeNamespace(rawId);
    if (!id) throw new Error(`policy: invalid namespace key "${rawId}" ("default" is reserved).`);
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error(`policy: namespaces["${id}"] must be an object.`);
    }
    for (const k of Object.keys(spec)) {
      if (!KNOWN_NAMESPACE_KEYS.has(k)) {
        throw new Error(`policy: unrecognized key "${k}" in namespaces["${id}"] (fail-closed).`);
      }
    }
    const allow = Array.isArray(spec.allow_recipients)
      ? spec.allow_recipients.map((a) => {
          if (!isAddress(String(a || ''))) {
            throw new Error(`policy: namespaces["${id}"].allow_recipients contains invalid address "${a}".`);
          }
          return String(a).toLowerCase();
        })
      : null;
    out[id] = {
      id,
      label: spec.label ? String(spec.label) : id,
      description: spec.description ? String(spec.description) : '',
      max_native_wei: parseNonNegBigInt(spec.max_native_wei, `namespaces.${id}.max_native_wei`),
      max_erc20: spec.max_erc20 ? parseErc20Map(spec.max_erc20, `namespaces.${id}.max_erc20`) : null,
      allow_recipients: allow,
      windows: spec.windows ? parseWindows(spec.windows) : null,
      rate_limits: spec.rate_limits ? parseRateLimits(spec.rate_limits) : null,
      contracts: spec.contracts ? parseContracts(spec.contracts) : null,
      recipient_tiers: spec.recipient_tiers ? parseRecipientTiers(spec.recipient_tiers) : null,
      gas_limits: spec.gas_limits ? parseGasLimits(spec.gas_limits) : null,
      paymaster_policy: spec.paymaster_policy ? parsePaymasterPolicy(spec.paymaster_policy) : null,
      require_approval_above:
        spec.require_approval_above !== undefined
          ? parseApprovalThreshold(spec.require_approval_above, `namespaces.${id}.require_approval_above`)
          : null,
      allow_arbitrary_calls: spec.allow_arbitrary_calls !== undefined ? spec.allow_arbitrary_calls === true : null,
      allow_unrestricted_session:
        spec.allow_unrestricted_session !== undefined ? spec.allow_unrestricted_session === true : null,
      default_session_ttl_seconds:
        spec.default_session_ttl_seconds != null
          ? parsePosInt(spec.default_session_ttl_seconds, `namespaces.${id}.default_session_ttl_seconds`)
          : null,
      max_session_ttl_seconds:
        spec.max_session_ttl_seconds != null
          ? parsePosInt(spec.max_session_ttl_seconds, `namespaces.${id}.max_session_ttl_seconds`)
          : null,
    };
  }
  return out;
}

function minBigInt(a, b) {
  if (a == null) return b ?? null;
  if (b == null) return a;
  return a <= b ? a : b;
}

function tightenTopErc20Map(parent, sub) {
  const p = parent || {};
  if (!sub) return { ...p };
  const out = {};
  for (const [tok, cap] of Object.entries(sub)) {
    if (p[tok] != null) {
      out[tok] = minBigInt(p[tok], cap);
    }
  }
  return out;
}

function tightenWindowErc20Map(parent, sub) {
  const p = parent || {};
  if (!sub) return { ...p };
  const out = { ...p };
  for (const [tok, cap] of Object.entries(sub)) {
    out[tok] = p[tok] != null ? minBigInt(p[tok], cap) : cap;
  }
  return out;
}

function tightenWindows(parentWin, subWin) {
  if (!subWin) return { ...(parentWin || {}) };
  const out = { ...(parentWin || {}) };
  for (const [dur, spec] of Object.entries(subWin)) {
    const p = out[dur];
    if (!p) {
      out[dur] = spec;
    } else {
      out[dur] = {
        key: dur,
        seconds: spec.seconds,
        max_native_wei: minBigInt(p.max_native_wei, spec.max_native_wei),
        max_prefund_wei: minBigInt(p.max_prefund_wei, spec.max_prefund_wei),
        max_erc20: tightenWindowErc20Map(p.max_erc20, spec.max_erc20),
      };
    }
  }
  return out;
}

function maxBigInt(a, b) {
  if (a == null) return b ?? null;
  if (b == null) return a;
  return a >= b ? a : b;
}

function minNum(a, b) {
  if (a == null) return b ?? null;
  if (b == null) return a;
  return Math.min(a, b);
}

function maxNum(a, b) {
  if (a == null) return b ?? null;
  if (b == null) return a;
  return Math.max(a, b);
}

function tightenGasLimits(parentGas, subGas) {
  if (!subGas) return parentGas || null;
  if (!parentGas) return subGas;
  const maxPrioGweiWei = minBigInt(parentGas.max_priority_fee_gwei_wei, subGas.max_priority_fee_gwei_wei);
  const maxBaseGweiWei = minBigInt(parentGas.max_base_fee_gwei_wei, subGas.max_base_fee_gwei_wei);
  return {
    max_fee_per_gas_wei: minBigInt(parentGas.max_fee_per_gas_wei, subGas.max_fee_per_gas_wei),
    max_priority_fee_per_gas_wei: minBigInt(
      parentGas.max_priority_fee_per_gas_wei,
      subGas.max_priority_fee_per_gas_wei,
    ),
    max_prefund_wei: minBigInt(parentGas.max_prefund_wei, subGas.max_prefund_wei),
    max_gas_wei_per_op: minBigInt(parentGas.max_gas_wei_per_op, subGas.max_gas_wei_per_op),
    max_gas_wei_window: mergeWeiWindowMaps(parentGas.max_gas_wei_window, subGas.max_gas_wei_window),
    max_priority_fee_gwei:
      maxPrioGweiWei === subGas.max_priority_fee_gwei_wei
        ? subGas.max_priority_fee_gwei
        : parentGas.max_priority_fee_gwei,
    max_priority_fee_gwei_wei: maxPrioGweiWei,
    max_base_fee_gwei:
      maxBaseGweiWei === subGas.max_base_fee_gwei_wei
        ? subGas.max_base_fee_gwei
        : parentGas.max_base_fee_gwei,
    max_base_fee_gwei_wei: maxBaseGweiWei,
    max_relayer_wei_per_op: minBigInt(parentGas.max_relayer_wei_per_op, subGas.max_relayer_wei_per_op),
    max_relayer_wei_window: mergeWeiWindowMaps(parentGas.max_relayer_wei_window, subGas.max_relayer_wei_window),
    min_relayer_balance_wei: maxBigInt(parentGas.min_relayer_balance_wei, subGas.min_relayer_balance_wei),
    max_reverted_gas_wei_per_hour: minBigInt(
      parentGas.max_reverted_gas_wei_per_hour,
      subGas.max_reverted_gas_wei_per_hour,
    ),
  };
}

function tightenPaymasterPolicy(parentPm, subPm) {
  if (!subPm) return parentPm || null;
  if (!parentPm || parentPm.enabled !== true) {
    // Sub-policy can never enable paymasters if the parent policy does not allow them.
    return {
      ...subPm,
      enabled: false,
      allow_paymasters: [],
    };
  }
  const enabled = Boolean(parentPm.enabled && subPm.enabled);
  const parentByAddr = new Map(parentPm.allow_paymasters.map((p) => [p.address, p]));
  const subList = subPm.allow_paymasters.length ? subPm.allow_paymasters : parentPm.allow_paymasters;
  const allowPaymasters = [];
  for (const sEntry of subList) {
    const pEntry = parentByAddr.get(sEntry.address);
    if (!pEntry) continue;
    allowPaymasters.push({
      address: pEntry.address,
      label: sEntry.label || pEntry.label,
      valid_after: maxNum(pEntry.valid_after, sEntry.valid_after),
      valid_until: minNum(pEntry.valid_until, sEntry.valid_until),
      max_sponsor_wei_per_op: minBigInt(pEntry.max_sponsor_wei_per_op, sEntry.max_sponsor_wei_per_op),
      max_sponsor_wei_window: mergeWeiWindowMaps(pEntry.max_sponsor_wei_window, sEntry.max_sponsor_wei_window),
    });
  }
  return {
    enabled,
    allow_paymasters: allowPaymasters,
    max_sponsor_wei_per_op: minBigInt(parentPm.max_sponsor_wei_per_op, subPm.max_sponsor_wei_per_op),
    max_sponsor_wei_window: mergeWeiWindowMaps(parentPm.max_sponsor_wei_window, subPm.max_sponsor_wei_window),
    valid_after: maxNum(parentPm.valid_after, subPm.valid_after),
    valid_until: minNum(parentPm.valid_until, subPm.valid_until),
    max_paymaster_data_bytes: minNum(parentPm.max_paymaster_data_bytes, subPm.max_paymaster_data_bytes),
    require_paymaster_code: Boolean(parentPm.require_paymaster_code || subPm.require_paymaster_code),
    min_paymaster_deposit_wei: maxBigInt(parentPm.min_paymaster_deposit_wei, subPm.min_paymaster_deposit_wei),
  };
}

const ACTION_SEVERITY = { allow: 0, approve: 1, deny: 2 };

function stricterAction(a, b) {
  return (ACTION_SEVERITY[a] ?? 0) >= (ACTION_SEVERITY[b] ?? 0) ? a : b;
}

function tightenApprovalThreshold(parent, sub) {
  if (!sub) return parent || null;
  if (!parent) return sub;
  return {
    native_wei: minBigInt(parent.native_wei, sub.native_wei),
    prefund_wei: minBigInt(parent.prefund_wei, sub.prefund_wei),
    erc20: tightenWindowErc20Map(parent.erc20, sub.erc20),
  };
}

function parentAllowedAddresses(policy) {
  const s = new Set((policy.allow_recipients || []).map((a) => String(a).toLowerCase()));
  for (const tier of policy.recipient_tiers || []) {
    for (const a of tier.addresses || []) s.add(String(a).toLowerCase());
  }
  for (const c of Object.keys(policy.contracts || {})) s.add(c.toLowerCase());
  return s;
}

function tightenContracts(parentContracts, subContracts, parentAllowed) {
  const pMap = parentContracts || {};
  if (!subContracts) return { ...pMap };
  const out = {};
  for (const [addr, pSpec] of Object.entries(pMap)) {
    const sSpec = subContracts[addr];
    const selectors = {};
    for (const [sel, pRule] of Object.entries(pSpec.selectors || {})) {
      const sRule = sSpec && sSpec.selectors && sSpec.selectors[sel];
      if (!sRule) {
        selectors[sel] = pRule;
      } else {
        selectors[sel] = {
          action: stricterAction(pRule.action, sRule.action),
          max_value_wei: minBigInt(pRule.max_value_wei, sRule.max_value_wei),
          args: [...(pRule.args || []), ...(sRule.args || [])],
          execution_rule: sRule.execution_rule || pRule.execution_rule,
        };
      }
    }
    if (sSpec) {
      for (const [sel, sRule] of Object.entries(sSpec.selectors || {})) {
        if (!selectors[sel] && sRule.action === 'deny') {
          selectors[sel] = sRule;
        }
      }
    }
    out[addr] = { selectors };
  }
  for (const [addr, sSpec] of Object.entries(subContracts)) {
    if (out[addr] || !parentAllowed.has(addr)) continue;
    const selectors = {};
    for (const [sel, sRule] of Object.entries(sSpec.selectors || {})) {
      if (sRule.action === 'deny') selectors[sel] = sRule;
    }
    if (Object.keys(selectors).length > 0) out[addr] = { selectors };
  }
  return out;
}

/**
 * Resolve the effective policy for an agent namespace.
 * Sub-policies can only tighten parent treasury ceilings (never relax them).
 */
export function resolveNamespacePolicy(policy, rawNamespace) {
  const ns = normalizeNamespace(rawNamespace);
  if (!ns || !policy) return policy;
  const map = policy.namespaces || {};
  const hasDeclared = Object.keys(map).length > 0;
  if (hasDeclared && !map[ns]) {
    throw new Error(`policy: unknown agent namespace "${ns}". Declare it under policy.namespaces.`);
  }
  const sub = map[ns];
  if (!sub) return { ...policy, activeNamespace: ns };

  const parentAllowed = parentAllowedAddresses(policy);
  let allowRecipients = policy.allow_recipients || [];
  if (sub.allow_recipients) {
    allowRecipients = sub.allow_recipients.filter((a) => parentAllowed.has(a));
  }
  const subTiers = (sub.recipient_tiers || [])
    .map((tier) => ({ ...tier, addresses: tier.addresses.filter((a) => parentAllowed.has(a)) }))
    .filter((tier) => tier.addresses.length > 0);
  const recipientTiers = sub.recipient_tiers
    ? [...(policy.recipient_tiers || []), ...subTiers]
    : policy.recipient_tiers;

  return {
    ...policy,
    activeNamespace: ns,
    max_native_wei: policy.max_native_wei == null ? null : minBigInt(policy.max_native_wei, sub.max_native_wei),
    max_erc20: tightenTopErc20Map(policy.max_erc20, sub.max_erc20),
    allow_recipients: allowRecipients,
    windows: tightenWindows(policy.windows, sub.windows),
    rate_limits: sub.rate_limits || policy.rate_limits,
    contracts: tightenContracts(policy.contracts, sub.contracts, parentAllowed),
    recipient_tiers: recipientTiers,
    gas_limits: tightenGasLimits(policy.gas_limits, sub.gas_limits),
    paymaster_policy: tightenPaymasterPolicy(policy.paymaster_policy, sub.paymaster_policy),
    require_approval_above: tightenApprovalThreshold(policy.require_approval_above, sub.require_approval_above),
    allow_arbitrary_calls:
      sub.allow_arbitrary_calls !== null
        ? Boolean(policy.allow_arbitrary_calls && sub.allow_arbitrary_calls)
        : policy.allow_arbitrary_calls,
    allow_unrestricted_session:
      sub.allow_unrestricted_session !== null
        ? Boolean(policy.allow_unrestricted_session && sub.allow_unrestricted_session)
        : policy.allow_unrestricted_session,
    default_session_ttl_seconds:
      sub.default_session_ttl_seconds != null
        ? Math.min(policy.default_session_ttl_seconds, sub.default_session_ttl_seconds)
        : policy.default_session_ttl_seconds,
    max_session_ttl_seconds:
      sub.max_session_ttl_seconds != null
        ? Math.min(policy.max_session_ttl_seconds, sub.max_session_ttl_seconds)
        : policy.max_session_ttl_seconds,
  };
}

export function emptyPolicy(path) {
  return {
    version: 1,
    max_native_wei: null,
    max_erc20: {},
    allow_recipients: [],
    require_dry_run_first: true,
    allow_arbitrary_calls: false,
    allow_unrestricted_session: false,
    pq_delivery: parsePqDelivery({}),
    require_signed_policy: false,
    windows: {},
    rate_limits: null,
    contracts: {},
    recipient_tiers: [],
    portfolio_caps: null,
    gas_limits: null,
    paymaster_policy: null,
    require_simulation: false,
    require_intent_binding: false,
    deny_eip7702_recipients: false,
    allow_eip7702_delegates: [],
    require_approval_above: null,
    approval_ttl_seconds: 900,
    default_session_ttl_seconds: DEFAULT_SESSION_TTL_SECONDS,
    max_session_ttl_seconds: MAX_SESSION_TTL_SECONDS,
    allow_perpetual_session: false,
    circuit_breaker: null,
    alerts: null,
    namespaces: {},
    require_integrity_manifest: false,
    delegation: null,
    global_budget: null,
    signed: false,
    path,
    missing: true,
  };
}

function parseGlobalBudget(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('policy: global_budget must be an object.');
  }
  const enabled = raw.enabled !== false;
  let chains = [...SUPPORTED_CHAIN_IDS];
  if (raw.chains != null) {
    if (!Array.isArray(raw.chains) || !raw.chains.length) {
      throw new Error('policy: global_budget.chains must be a non-empty array of chain IDs.');
    }
    chains = raw.chains.map((c, i) => parsePosInt(c, `global_budget.chains[${i}]`));
  }
  const maxEthPerOp = parseNonNegBigInt(raw.max_eth_wei_per_op, 'global_budget.max_eth_wei_per_op');
  const maxUsdPerOp =
    raw.max_usd_cents_per_op != null
      ? parseNonNegBigInt(raw.max_usd_cents_per_op, 'global_budget.max_usd_cents_per_op')
      : raw.max_usd_per_op != null
        ? parseUsdToCents(raw.max_usd_per_op, 'global_budget.max_usd_per_op')
        : null;

  const windows = {};
  if (raw.windows != null) {
    if (typeof raw.windows !== 'object' || Array.isArray(raw.windows)) {
      throw new Error('policy: global_budget.windows must be an object.');
    }
    for (const [durKey, spec] of Object.entries(raw.windows)) {
      const seconds = parseDurationSeconds(durKey);
      if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
        throw new Error(`policy: global_budget.windows["${durKey}"] must be an object.`);
      }
      const wEth = parseNonNegBigInt(spec.max_eth_wei, `global_budget.windows.${durKey}.max_eth_wei`);
      const wUsd =
        spec.max_usd_cents != null
          ? parseNonNegBigInt(spec.max_usd_cents, `global_budget.windows.${durKey}.max_usd_cents`)
          : spec.max_usd != null
            ? parseUsdToCents(spec.max_usd, `global_budget.windows.${durKey}.max_usd`)
            : null;
      windows[durKey] = {
        key: durKey,
        seconds,
        max_eth_wei: wEth,
        max_usd_cents: wUsd,
      };
    }
  }

  const prices = {};
  const rawPrices = raw.prices_usd_cents || raw.prices_usd || null;
  if (rawPrices != null) {
    if (typeof rawPrices !== 'object' || Array.isArray(rawPrices)) {
      throw new Error('policy: global_budget.prices_usd_cents must be an object.');
    }
    const isCentsMap = Boolean(raw.prices_usd_cents);
    for (const [k, v] of Object.entries(rawPrices)) {
      const key = String(k).trim().toLowerCase();
      if (!key) continue;
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        const cents =
          v.usd_cents != null
            ? parseNonNegBigInt(v.usd_cents, `global_budget.prices[${k}].usd_cents`)
            : parseUsdToCents(v.usd, `global_budget.prices[${k}].usd`);
        const decimals = v.decimals != null ? parsePosInt(v.decimals, `global_budget.prices[${k}].decimals`) : 18;
        prices[key] = { usd_cents: cents, decimals };
      } else {
        prices[key] = isCentsMap
          ? parseNonNegBigInt(v, `global_budget.prices_usd_cents[${k}]`)
          : parseUsdToCents(v, `global_budget.prices_usd[${k}]`);
      }
    }
  }

  return {
    enabled,
    chains,
    max_eth_wei_per_op: maxEthPerOp,
    max_usd_cents_per_op: maxUsdPerOp,
    windows,
    prices_usd_cents: prices,
    fail_closed_unpriced: raw.fail_closed_unpriced !== false,
  };
}

function parseDelegationPolicy(raw) {
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('policy: delegation must be an object.');
  }
  const maxDepth = raw.max_depth != null ? parsePosInt(raw.max_depth, 'delegation.max_depth') : 5;
  if (maxDepth > 5) {
    throw new Error('policy: delegation.max_depth cannot exceed 5.');
  }
  return {
    enabled: raw.enabled !== false,
    max_depth: maxDepth,
  };
}

export function parsePolicyDocument(j) {
  if (!j || typeof j !== 'object' || Array.isArray(j)) {
    throw new Error('policy.json must be a JSON object.');
  }
  const hasV2Field = Object.keys(j).some((k) => V2_ONLY_KEYS.has(k));
  const version = j.version != null ? Number(j.version) : hasV2Field ? 2 : 1;
  if (version !== 1 && version !== 2) {
    throw new Error(`policy: unsupported version ${j.version} (expected 1 or 2).`);
  }
  if (version === 2) {
    for (const k of Object.keys(j)) {
      if (!KNOWN_POLICY_KEYS.has(k)) {
        throw new Error(`policy: unrecognized key "${k}" in v2 policy.json (fail-closed).`);
      }
    }
  }
  const allow = Array.isArray(j.allow_recipients)
    ? j.allow_recipients.map((a) => String(a).toLowerCase()).filter(isAddress)
    : [];
  const maxErc = {};
  if (j.max_erc20 && typeof j.max_erc20 === 'object') {
    for (const [k, v] of Object.entries(j.max_erc20)) {
      if (isAddress(k)) maxErc[k.toLowerCase()] = BigInt(v);
    }
  }
  const allowDelegates = [];
  if (j.allow_eip7702_delegates != null) {
    if (!Array.isArray(j.allow_eip7702_delegates)) {
      throw new Error('policy: allow_eip7702_delegates must be an array of addresses.');
    }
    for (const a of j.allow_eip7702_delegates) {
      if (!isAddress(String(a || ''))) {
        throw new Error(`policy: allow_eip7702_delegates contains invalid address "${a}".`);
      }
      allowDelegates.push(String(a).toLowerCase());
    }
  }
  return {
    version,
    max_native_wei: j.max_native_wei == null || j.max_native_wei === '' ? null : BigInt(j.max_native_wei),
    max_erc20: maxErc,
    allow_recipients: allow,
    require_dry_run_first: j.require_dry_run_first !== false,
    allow_arbitrary_calls: j.allow_arbitrary_calls === true,
    pq_delivery: parsePqDelivery(j),
    allow_unrestricted_session: j.allow_unrestricted_session === true,
    require_signed_policy: j.require_signed_policy === true,
    windows: parseWindows(j.windows),
    rate_limits: parseRateLimits(j.rate_limits),
    contracts: parseContracts(j.contracts),
    recipient_tiers: parseRecipientTiers(j.recipient_tiers),
    portfolio_caps: parsePortfolioCaps(j.portfolio_caps),
    gas_limits: parseGasLimits(j.gas_limits),
    paymaster_policy: parsePaymasterPolicy(j.paymaster_policy),
    require_simulation: j.require_simulation === true,
    require_intent_binding: j.require_intent_binding === true,
    deny_eip7702_recipients: j.deny_eip7702_recipients === true,
    allow_eip7702_delegates: allowDelegates,
    require_approval_above: parseApprovalThreshold(j.require_approval_above, 'require_approval_above'),
    approval_ttl_seconds:
      j.approval_ttl_seconds != null ? parsePosInt(j.approval_ttl_seconds, 'approval_ttl_seconds') : 900,
    default_session_ttl_seconds:
      j.default_session_ttl_seconds != null
        ? parsePosInt(j.default_session_ttl_seconds, 'default_session_ttl_seconds')
        : DEFAULT_SESSION_TTL_SECONDS,
    max_session_ttl_seconds:
      j.max_session_ttl_seconds != null
        ? parsePosInt(j.max_session_ttl_seconds, 'max_session_ttl_seconds')
        : MAX_SESSION_TTL_SECONDS,
    allow_perpetual_session: j.allow_perpetual_session === true,
    circuit_breaker: parseCircuitBreaker(j.circuit_breaker),
    alerts: parseAlerts(j.alerts),
    namespaces: parseNamespaces(j.namespaces),
    require_integrity_manifest: j.require_integrity_manifest === true,
    delegation: parseDelegationPolicy(j.delegation),
    global_budget: parseGlobalBudget(j.global_budget),
  };
}

/**
 * Collect all HITL approval triggers for an inspected UserOp that passed hard DENY checks.
 */
export function evaluateApprovalTriggers(move, ercTotals, matchedSelectors, policy) {
  const triggers = [];

  for (const m of matchedSelectors || []) {
    if (m.action === 'approve') {
      triggers.push(`selector ${m.to}:0x${m.selector} requires approval`);
    }
  }

  for (const [addr, flow] of Object.entries((move && move.byRecipient) || {})) {
    for (const tier of policy.recipient_tiers || []) {
      if (!tier.addresses.includes(addr)) continue;
      if (tier.action === 'approve') {
        triggers.push(`recipient tier "${tier.name}" (${addr}) requires approval`);
      }
      const th = tier.require_approval_above;
      if (th) {
        if (th.native_wei != null && flow.native > th.native_wei) {
          triggers.push(`native send ${flow.native} wei to ${addr} exceeds tier "${tier.name}" approval threshold ${th.native_wei}`);
        }
        for (const [tok, amt] of Object.entries(flow.erc20 || {})) {
          if (th.erc20[tok] != null && amt > th.erc20[tok]) {
            triggers.push(`token ${tok} send ${amt} to ${addr} exceeds tier "${tier.name}" approval threshold ${th.erc20[tok]}`);
          }
        }
      }
    }
  }

  const top = policy.require_approval_above;
  if (top) {
    if (top.native_wei != null && move.native > top.native_wei) {
      triggers.push(`native+prefund ${move.native} wei exceeds require_approval_above.native_wei ${top.native_wei}`);
    }
    if (top.prefund_wei != null && move.prefund > top.prefund_wei) {
      triggers.push(`prefund ${move.prefund} wei exceeds require_approval_above.prefund_wei ${top.prefund_wei}`);
    }
    for (const [tok, amt] of ercTotals || []) {
      if (top.erc20[tok] != null && amt > top.erc20[tok]) {
        triggers.push(`token ${tok} amount ${amt} exceeds require_approval_above.erc20 ${top.erc20[tok]}`);
      }
    }
  }

  return triggers;
}

function parsePqDelivery(j) {
  const defaultPq = {
    enabled: false,
    allow_vaults: [],
    allow_recipients: [],
    allow_ops: [],
    max_outer_gas_wei: null,
    require_dry_run_first: true,
  };
  const pqRaw = j.pq_delivery && typeof j.pq_delivery === 'object' ? j.pq_delivery : null;
  const pq_delivery = pqRaw
    ? {
        enabled: pqRaw.enabled === true,
        allow_vaults: Array.isArray(pqRaw.allow_vaults)
          ? pqRaw.allow_vaults.map((a) => String(a).toLowerCase()).filter(isAddress)
          : [],
        allow_recipients: Array.isArray(pqRaw.allow_recipients)
          ? pqRaw.allow_recipients.map((a) => String(a).toLowerCase()).filter(isAddress)
          : [],
        allow_ops: Array.isArray(pqRaw.allow_ops)
          ? pqRaw.allow_ops.map((s) => String(s).trim().toUpperCase()).filter(Boolean)
          : ['PAY', 'VOID'],
        max_outer_gas_wei:
          pqRaw.max_outer_gas_wei == null || pqRaw.max_outer_gas_wei === ''
            ? null
            : BigInt(pqRaw.max_outer_gas_wei),
        require_dry_run_first: pqRaw.require_dry_run_first !== false,
      }
    : defaultPq;
  return pq_delivery;
}
