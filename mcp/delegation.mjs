/**
 * Monotonic UCAN/Macaroon-style sub-agent capability delegation with chained
 * attenuation proofs and tamper-evident revocation tombstones.
 *
 * A parent agent (starting from the owner-signed root policy) can mint a signed
 * DelegationToken granting a strictly narrower subset of its permissions to a
 * child sub-agent: lower spend ceilings, shorter expiry, narrower recipient /
 * contract / selector allowlist, stricter gas caps, and strictly decreasing
 * remaining delegation depth.
 *
 * Verification checks every hop back to the owner-signed root policy, enforces
 * strict monotonicity (throwing ATTENUATION_VIOLATION on any widened caveat),
 * verifies ECDSA signatures, checks time bounds, checks delegation revocation
 * tombstones and key/epoch tombstones, and fails closed on any forge or tamper.
 * Zero npm dependencies.
 */
import { createHash, randomBytes } from 'node:crypto';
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
import { keccak256 } from './eth-crypto.mjs';
import { castSign } from './cast-sign.mjs';
import { verifyHashSignature } from './signer-worker.mjs';
import { GENESIS_HASH, recordAuditSafe } from './audit.mjs';
import { parseDurationSeconds } from './policy-schema.mjs';
import { assertKeyNotRevoked } from './tombstone.mjs';

export const DELEGATION_VERSION = 1;
export const DELEGATION_DOMAIN = 'blacksmith-delegation-v1\n';
export const MAX_DELEGATION_DEPTH = 5;
export const GENESIS_PARENT_HASH = '0x' + '00'.repeat(32);

const KNOWN_CAVEAT_KEYS = new Set([
  'max_native_wei',
  'max_erc20',
  'allow_recipients',
  'contracts',
  'windows',
  'gas_limits',
  'require_approval_above',
  'allow_arbitrary_calls',
  'allow_unrestricted_session',
]);

const ACTION_SEVERITY = { allow: 0, approve: 1, deny: 2 };
const LOCK_TIMEOUT_MS = 5000;
const STALE_LOCK_MS = 30_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

function defaultHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function delegationsPath(homeDir = defaultHome()) {
  return join(homeDir, 'delegations.json');
}

export function delegationRevocationsPath(homeDir = defaultHome()) {
  return join(homeDir, 'delegations-revoked.jsonl');
}

function delegationLockPath(homeDir = defaultHome()) {
  return join(homeDir, 'delegations.lock');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    entries.push(JSON.stringify(k) + ':' + canonicalJson(value[k]));
  }
  return '{' + entries.join(',') + '}';
}

function attenuationError(msg) {
  const err = new Error(`ATTENUATION_VIOLATION: ${msg}`);
  err.code = 'ATTENUATION_VIOLATION';
  return err;
}

function delegationError(code, msg) {
  const err = new Error(`${code}: ${msg}`);
  err.code = code;
  return err;
}

function normAddr(v, label, required = true) {
  const s = String(v || '').trim();
  if (!s) {
    if (required) throw delegationError('DELEGATION_INVALID', `${label} address is required.`);
    return '';
  }
  if (!isAddress(s)) throw delegationError('DELEGATION_INVALID', `invalid ${label} address "${v}".`);
  return s.toLowerCase();
}

function normHash32(v, label) {
  const s = String(v || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(s)) {
    throw delegationError('DELEGATION_INVALID', `${label} must be a 32-byte 0x-hex hash.`);
  }
  return s;
}

function parseNonNegBigIntStrict(v, label) {
  if (v == null || v === '') return null;
  let b;
  try {
    b = BigInt(v);
  } catch {
    throw attenuationError(`${label} must be a non-negative integer.`);
  }
  if (b < 0n) throw attenuationError(`${label} must be non-negative.`);
  return b;
}

function parentAllowedAddresses(policy) {
  const s = new Set((policy.allow_recipients || []).map((a) => String(a).toLowerCase()));
  for (const tier of policy.recipient_tiers || []) {
    for (const a of tier.addresses || []) s.add(String(a).toLowerCase());
  }
  for (const c of Object.keys(policy.contracts || {})) s.add(c.toLowerCase());
  return s;
}

/**
 * Normalize raw caveats into a canonical JSON-serializable shape for signing
 * and strict attenuation verification. Rejects unrecognized keys (fail-closed).
 */
export function normalizeCaveats(raw) {
  if (raw == null) return {};
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw attenuationError('caveats must be a JSON object.');
  }
  for (const k of Object.keys(raw)) {
    if (!KNOWN_CAVEAT_KEYS.has(k)) {
      throw attenuationError(`unrecognized caveat key "${k}" (fail-closed).`);
    }
  }
  const out = {};

  if (raw.max_native_wei != null && raw.max_native_wei !== '') {
    out.max_native_wei = parseNonNegBigIntStrict(raw.max_native_wei, 'caveats.max_native_wei').toString();
  }

  if (raw.max_erc20 != null) {
    if (typeof raw.max_erc20 !== 'object' || Array.isArray(raw.max_erc20)) {
      throw attenuationError('caveats.max_erc20 must be an object mapping token addresses to integer caps.');
    }
    const m = {};
    for (const [tok, cap] of Object.entries(raw.max_erc20)) {
      const t = normAddr(tok, 'caveats.max_erc20 token', true);
      m[t] = parseNonNegBigIntStrict(cap, `caveats.max_erc20[${t}]`).toString();
    }
    out.max_erc20 = m;
  }

  if (raw.allow_recipients != null) {
    if (!Array.isArray(raw.allow_recipients)) {
      throw attenuationError('caveats.allow_recipients must be an array of addresses.');
    }
    const dedup = [...new Set(raw.allow_recipients.map((a) => normAddr(a, 'caveats.allow_recipients', true)))].sort();
    out.allow_recipients = dedup;
  }

  if (raw.contracts != null) {
    if (typeof raw.contracts !== 'object' || Array.isArray(raw.contracts)) {
      throw attenuationError('caveats.contracts must be an object.');
    }
    const contracts = {};
    for (const [addr, spec] of Object.entries(raw.contracts)) {
      const a = normAddr(addr, 'caveats.contracts address', true);
      if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
        throw attenuationError(`caveats.contracts["${a}"] must be an object.`);
      }
      const rawSels = spec.selectors || {};
      if (typeof rawSels !== 'object' || Array.isArray(rawSels)) {
        throw attenuationError(`caveats.contracts["${a}"].selectors must be an object.`);
      }
      const selectors = {};
      for (const [selKey, rule] of Object.entries(rawSels)) {
        const cleanSel = String(selKey).replace(/^0x/i, '').toLowerCase();
        if (!/^[0-9a-f]{8}$/.test(cleanSel)) {
          throw attenuationError(`caveats.contracts["${a}"].selectors has invalid 4-byte selector "${selKey}".`);
        }
        if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
          throw attenuationError(`caveats.contracts["${a}"].selectors["${selKey}"] must be an object.`);
        }
        const action = rule.action != null && rule.action !== '' ? String(rule.action).trim().toLowerCase() : 'allow';
        if (!(action in ACTION_SEVERITY)) {
          throw attenuationError(`invalid selector action "${rule.action}" for ${a}:0x${cleanSel}.`);
        }
        const entry = { action };
        if (rule.max_value_wei != null && rule.max_value_wei !== '') {
          entry.max_value_wei = parseNonNegBigIntStrict(
            rule.max_value_wei,
            `caveats.contracts[${a}].selectors[0x${cleanSel}].max_value_wei`,
          ).toString();
        }
        if (Array.isArray(rule.args) && rule.args.length > 0) {
          entry.args = rule.args.map((arg) => ({ ...arg }));
        }
        selectors[cleanSel] = entry;
      }
      contracts[a] = { selectors };
    }
    out.contracts = contracts;
  }

  if (raw.windows != null) {
    if (typeof raw.windows !== 'object' || Array.isArray(raw.windows)) {
      throw attenuationError('caveats.windows must be an object.');
    }
    const windows = {};
    for (const [durKey, spec] of Object.entries(raw.windows)) {
      parseDurationSeconds(durKey);
      if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
        throw attenuationError(`caveats.windows["${durKey}"] must be an object.`);
      }
      const w = {};
      if (spec.max_native_wei != null && spec.max_native_wei !== '') {
        w.max_native_wei = parseNonNegBigIntStrict(spec.max_native_wei, `caveats.windows.${durKey}.max_native_wei`).toString();
      }
      if (spec.max_prefund_wei != null && spec.max_prefund_wei !== '') {
        w.max_prefund_wei = parseNonNegBigIntStrict(spec.max_prefund_wei, `caveats.windows.${durKey}.max_prefund_wei`).toString();
      }
      if (spec.max_erc20 != null) {
        if (typeof spec.max_erc20 !== 'object' || Array.isArray(spec.max_erc20)) {
          throw attenuationError(`caveats.windows.${durKey}.max_erc20 must be an object.`);
        }
        const em = {};
        for (const [tok, cap] of Object.entries(spec.max_erc20)) {
          const t = normAddr(tok, `caveats.windows.${durKey}.max_erc20 token`, true);
          em[t] = parseNonNegBigIntStrict(cap, `caveats.windows.${durKey}.max_erc20[${t}]`).toString();
        }
        w.max_erc20 = em;
      }
      windows[durKey] = w;
    }
    out.windows = windows;
  }

  if (raw.gas_limits != null) {
    if (typeof raw.gas_limits !== 'object' || Array.isArray(raw.gas_limits)) {
      throw attenuationError('caveats.gas_limits must be an object.');
    }
    const gl = {};
    const fields = [
      'max_fee_per_gas_wei',
      'max_priority_fee_per_gas_wei',
      'max_prefund_wei',
      'max_gas_wei_per_op',
      'max_relayer_wei_per_op',
      'min_relayer_balance_wei',
      'max_reverted_gas_wei_per_hour',
    ];
    for (const k of Object.keys(raw.gas_limits)) {
      if (!fields.includes(k)) {
        throw attenuationError(`unrecognized caveats.gas_limits key "${k}".`);
      }
      if (raw.gas_limits[k] != null && raw.gas_limits[k] !== '') {
        gl[k] = parseNonNegBigIntStrict(raw.gas_limits[k], `caveats.gas_limits.${k}`).toString();
      }
    }
    out.gas_limits = gl;
  }

  if (raw.require_approval_above != null) {
    if (typeof raw.require_approval_above !== 'object' || Array.isArray(raw.require_approval_above)) {
      throw attenuationError('caveats.require_approval_above must be an object.');
    }
    const th = {};
    if (raw.require_approval_above.native_wei != null && raw.require_approval_above.native_wei !== '') {
      th.native_wei = parseNonNegBigIntStrict(
        raw.require_approval_above.native_wei,
        'caveats.require_approval_above.native_wei',
      ).toString();
    }
    if (raw.require_approval_above.prefund_wei != null && raw.require_approval_above.prefund_wei !== '') {
      th.prefund_wei = parseNonNegBigIntStrict(
        raw.require_approval_above.prefund_wei,
        'caveats.require_approval_above.prefund_wei',
      ).toString();
    }
    if (raw.require_approval_above.erc20 != null) {
      const em = {};
      for (const [tok, cap] of Object.entries(raw.require_approval_above.erc20)) {
        const t = normAddr(tok, 'caveats.require_approval_above.erc20 token', true);
        em[t] = parseNonNegBigIntStrict(cap, `caveats.require_approval_above.erc20[${t}]`).toString();
      }
      th.erc20 = em;
    }
    out.require_approval_above = th;
  }

  if (raw.allow_arbitrary_calls !== undefined) {
    if (typeof raw.allow_arbitrary_calls !== 'boolean') {
      throw attenuationError('caveats.allow_arbitrary_calls must be a boolean.');
    }
    out.allow_arbitrary_calls = raw.allow_arbitrary_calls;
  }

  if (raw.allow_unrestricted_session !== undefined) {
    if (typeof raw.allow_unrestricted_session !== 'boolean') {
      throw attenuationError('caveats.allow_unrestricted_session must be a boolean.');
    }
    out.allow_unrestricted_session = raw.allow_unrestricted_session;
  }

  return out;
}

/**
 * Pure monotonic policy attenuation lattice function.
 * Given a parsed parent policy and a child's caveats, strictly verifies that
 * every caveat is <= parent's authority (zero privilege escalation) and returns
 * the narrowed effective policy for the child.
 *
 * Throws ATTENUATION_VIOLATION if ANY dimension attempts to widen parent authority.
 */
export function attenuatePolicy(parentPolicy, rawCaveats) {
  if (!parentPolicy || parentPolicy.missing) {
    throw attenuationError('parent policy is missing.');
  }
  const caveats = normalizeCaveats(rawCaveats);
  const parentAllowed = parentAllowedAddresses(parentPolicy);

  // 1. max_native_wei: child <= parent
  let nextMaxNative = parentPolicy.max_native_wei;
  if (caveats.max_native_wei != null) {
    const childCap = BigInt(caveats.max_native_wei);
    if (parentPolicy.max_native_wei == null) {
      throw attenuationError('parent policy has no max_native_wei ceiling; cannot delegate native spend.');
    }
    if (childCap > parentPolicy.max_native_wei) {
      throw attenuationError(
        `max_native_wei ${childCap} exceeds parent ceiling ${parentPolicy.max_native_wei}.`,
      );
    }
    nextMaxNative = childCap;
  }

  // 2. max_erc20: every child token must exist in parent with child <= parent
  let nextMaxErc20 = { ...(parentPolicy.max_erc20 || {}) };
  if (caveats.max_erc20 != null) {
    const narrowed = {};
    for (const [tok, capStr] of Object.entries(caveats.max_erc20)) {
      const cap = BigInt(capStr);
      if (parentPolicy.max_erc20[tok] == null) {
        throw attenuationError(`token ${tok} is not authorized in parent policy max_erc20.`);
      }
      if (cap > parentPolicy.max_erc20[tok]) {
        throw attenuationError(
          `max_erc20[${tok}] (${cap}) exceeds parent ceiling (${parentPolicy.max_erc20[tok]}).`,
        );
      }
      narrowed[tok] = cap;
    }
    nextMaxErc20 = narrowed;
  }

  // 3. allow_recipients: strict subset of parent allowed addresses
  let nextAllowRecipients = [...(parentPolicy.allow_recipients || [])];
  if (caveats.allow_recipients != null) {
    for (const addr of caveats.allow_recipients) {
      if (!parentAllowed.has(addr)) {
        throw attenuationError(`recipient ${addr} is not permitted by parent policy.`);
      }
    }
    nextAllowRecipients = [...caveats.allow_recipients];
  }

  // 4. allow_arbitrary_calls / allow_unrestricted_session: false cannot widen to true
  let nextArbitrary = Boolean(parentPolicy.allow_arbitrary_calls);
  if (caveats.allow_arbitrary_calls !== undefined) {
    if (caveats.allow_arbitrary_calls === true && !parentPolicy.allow_arbitrary_calls) {
      throw attenuationError('cannot enable allow_arbitrary_calls when parent policy forbids it.');
    }
    nextArbitrary = Boolean(parentPolicy.allow_arbitrary_calls && caveats.allow_arbitrary_calls);
  }

  let nextUnrestricted = Boolean(parentPolicy.allow_unrestricted_session);
  if (caveats.allow_unrestricted_session !== undefined) {
    if (caveats.allow_unrestricted_session === true && !parentPolicy.allow_unrestricted_session) {
      throw attenuationError('cannot enable allow_unrestricted_session when parent policy forbids it.');
    }
    nextUnrestricted = Boolean(parentPolicy.allow_unrestricted_session && caveats.allow_unrestricted_session);
  }

  // 5. contracts & selectors: strict subset / stricter action / lower max_value_wei / intersected args
  const parentContracts = parentPolicy.contracts || {};
  let nextContracts = {};
  if (caveats.contracts != null) {
    for (const [addr, cSpec] of Object.entries(caveats.contracts)) {
      if (!parentAllowed.has(addr)) {
        throw attenuationError(`contract ${addr} is not permitted by parent policy.`);
      }
      if (caveats.allow_recipients != null && !nextAllowRecipients.includes(addr)) {
        // Ensure child contracts are also consistent if child explicitly restricted allow_recipients
        // unless the contract itself is explicitly listed with deny-only rules.
        const allDeny = Object.values(cSpec.selectors || {}).every((r) => r.action === 'deny');
        if (!allDeny) {
          throw attenuationError(
            `contract ${addr} is excluded by child caveats.allow_recipients.`,
          );
        }
      }
      const pSpec = parentContracts[addr];
      const selectors = {};
      for (const [sel, cRule] of Object.entries(cSpec.selectors || {})) {
        const pRule = pSpec && pSpec.selectors && pSpec.selectors[sel];
        if (!pRule) {
          if (cRule.action !== 'deny' && !parentPolicy.allow_arbitrary_calls) {
            throw attenuationError(
              `selector 0x${sel} on contract ${addr} is not permitted by parent policy.`,
            );
          }
          selectors[sel] = {
            action: cRule.action,
            max_value_wei: cRule.max_value_wei != null ? BigInt(cRule.max_value_wei) : null,
            args: Array.isArray(cRule.args) ? [...cRule.args] : [],
            execution_rule: null,
          };
          continue;
        }
        if (ACTION_SEVERITY[cRule.action] < ACTION_SEVERITY[pRule.action]) {
          throw attenuationError(
            `selector 0x${sel} on ${addr} widens action from "${pRule.action}" to "${cRule.action}".`,
          );
        }
        let nextVal = pRule.max_value_wei;
        if (cRule.max_value_wei != null) {
          const cv = BigInt(cRule.max_value_wei);
          if (pRule.max_value_wei != null && cv > pRule.max_value_wei) {
            throw attenuationError(
              `selector 0x${sel} on ${addr} max_value_wei ${cv} exceeds parent cap ${pRule.max_value_wei}.`,
            );
          }
          nextVal = cv;
        }
        selectors[sel] = {
          action: cRule.action,
          max_value_wei: nextVal,
          args: [...(pRule.args || []), ...(cRule.args || [])],
          execution_rule: pRule.execution_rule || null,
        };
      }
      // Preserve any parent deny rules on this contract so child cannot drop a deny rule.
      if (pSpec && pSpec.selectors) {
        for (const [sel, pRule] of Object.entries(pSpec.selectors)) {
          if (pRule.action === 'deny' && !selectors[sel]) {
            selectors[sel] = pRule;
          }
        }
      }
      nextContracts[addr] = { selectors };
    }
  } else {
    // Inherit parent contracts, filtered to child's allow_recipients if narrowed.
    const childAllowSet = caveats.allow_recipients != null ? new Set(nextAllowRecipients) : null;
    for (const [addr, pSpec] of Object.entries(parentContracts)) {
      if (childAllowSet && !childAllowSet.has(addr)) continue;
      nextContracts[addr] = pSpec;
    }
  }

  // Filter recipient_tiers to child's allowed addresses when child narrowed allow_recipients
  const childAllowSet =
    caveats.allow_recipients != null
      ? new Set([...nextAllowRecipients, ...Object.keys(nextContracts)])
      : null;
  const nextRecipientTiers = childAllowSet
    ? (parentPolicy.recipient_tiers || [])
        .map((tier) => ({
          ...tier,
          addresses: (tier.addresses || []).filter((a) => childAllowSet.has(a)),
        }))
        .filter((tier) => tier.addresses.length > 0)
    : parentPolicy.recipient_tiers || [];

  // 6. windows: every child window cap must be <= parent window cap (and <= parent top-level cap)
  const nextWindows = { ...(parentPolicy.windows || {}) };
  if (caveats.windows != null) {
    for (const [durKey, cWin] of Object.entries(caveats.windows)) {
      const seconds = parseDurationSeconds(durKey);
      const pWin = nextWindows[durKey];
      let wNative = pWin ? pWin.max_native_wei : null;
      if (cWin.max_native_wei != null) {
        const cn = BigInt(cWin.max_native_wei);
        if (nextMaxNative != null && cn > nextMaxNative) {
          throw attenuationError(
            `windows.${durKey}.max_native_wei ${cn} exceeds max_native_wei ${nextMaxNative}.`,
          );
        }
        if (pWin && pWin.max_native_wei != null && cn > pWin.max_native_wei) {
          throw attenuationError(
            `windows.${durKey}.max_native_wei ${cn} exceeds parent window cap ${pWin.max_native_wei}.`,
          );
        }
        wNative = cn;
      }
      let wPrefund = pWin ? pWin.max_prefund_wei : null;
      if (cWin.max_prefund_wei != null) {
        const cp = BigInt(cWin.max_prefund_wei);
        if (pWin && pWin.max_prefund_wei != null && cp > pWin.max_prefund_wei) {
          throw attenuationError(
            `windows.${durKey}.max_prefund_wei ${cp} exceeds parent window cap ${pWin.max_prefund_wei}.`,
          );
        }
        wPrefund = cp;
      }
      const wErc = { ...(pWin ? pWin.max_erc20 : {}) };
      if (cWin.max_erc20 != null) {
        for (const [tok, capStr] of Object.entries(cWin.max_erc20)) {
          const cap = BigInt(capStr);
          if (parentPolicy.max_erc20[tok] == null) {
            throw attenuationError(`windows.${durKey}.max_erc20[${tok}] is not authorized in parent policy.`);
          }
          if (pWin && pWin.max_erc20 && pWin.max_erc20[tok] != null && cap > pWin.max_erc20[tok]) {
            throw attenuationError(
              `windows.${durKey}.max_erc20[${tok}] (${cap}) exceeds parent window cap (${pWin.max_erc20[tok]}).`,
            );
          }
          if (nextMaxErc20[tok] != null && cap > nextMaxErc20[tok]) {
            throw attenuationError(
              `windows.${durKey}.max_erc20[${tok}] (${cap}) exceeds max_erc20 cap (${nextMaxErc20[tok]}).`,
            );
          }
          wErc[tok] = cap;
        }
      }
      nextWindows[durKey] = {
        key: durKey,
        seconds,
        max_native_wei: wNative,
        max_prefund_wei: wPrefund,
        max_erc20: wErc,
      };
    }
  }

  // 7. gas_limits: upper-bound caps must be <= parent, floor (min_relayer_balance_wei) must be >= parent
  let nextGasLimits = parentPolicy.gas_limits ? { ...parentPolicy.gas_limits } : null;
  if (caveats.gas_limits != null) {
    const pGas = parentPolicy.gas_limits || {};
    const outGas = {
      max_fee_per_gas_wei: pGas.max_fee_per_gas_wei ?? null,
      max_priority_fee_per_gas_wei: pGas.max_priority_fee_per_gas_wei ?? null,
      max_prefund_wei: pGas.max_prefund_wei ?? null,
      max_gas_wei_per_op: pGas.max_gas_wei_per_op ?? null,
      max_gas_wei_window: { ...(pGas.max_gas_wei_window || {}) },
      max_priority_fee_gwei: pGas.max_priority_fee_gwei ?? null,
      max_priority_fee_gwei_wei: pGas.max_priority_fee_gwei_wei ?? null,
      max_base_fee_gwei: pGas.max_base_fee_gwei ?? null,
      max_base_fee_gwei_wei: pGas.max_base_fee_gwei_wei ?? null,
      max_relayer_wei_per_op: pGas.max_relayer_wei_per_op ?? null,
      max_relayer_wei_window: { ...(pGas.max_relayer_wei_window || {}) },
      min_relayer_balance_wei: pGas.min_relayer_balance_wei ?? null,
      max_reverted_gas_wei_per_hour: pGas.max_reverted_gas_wei_per_hour ?? null,
    };
    const upperFields = [
      'max_fee_per_gas_wei',
      'max_priority_fee_per_gas_wei',
      'max_prefund_wei',
      'max_gas_wei_per_op',
      'max_relayer_wei_per_op',
      'max_reverted_gas_wei_per_hour',
    ];
    for (const f of upperFields) {
      if (caveats.gas_limits[f] != null) {
        const cv = BigInt(caveats.gas_limits[f]);
        if (outGas[f] != null && cv > outGas[f]) {
          throw attenuationError(`gas_limits.${f} (${cv}) exceeds parent ceiling (${outGas[f]}).`);
        }
        outGas[f] = cv;
      }
    }
    if (caveats.gas_limits.min_relayer_balance_wei != null) {
      const cv = BigInt(caveats.gas_limits.min_relayer_balance_wei);
      if (outGas.min_relayer_balance_wei != null && cv < outGas.min_relayer_balance_wei) {
        throw attenuationError(
          `gas_limits.min_relayer_balance_wei (${cv}) is below parent floor (${outGas.min_relayer_balance_wei}).`,
        );
      }
      outGas.min_relayer_balance_wei = cv;
    }
    nextGasLimits = outGas;
  }

  // 8. require_approval_above: child thresholds must be <= parent thresholds (stricter approval)
  let nextApproval = parentPolicy.require_approval_above
    ? {
        native_wei: parentPolicy.require_approval_above.native_wei ?? null,
        prefund_wei: parentPolicy.require_approval_above.prefund_wei ?? null,
        erc20: { ...(parentPolicy.require_approval_above.erc20 || {}) },
      }
    : null;
  if (caveats.require_approval_above != null) {
    const base = nextApproval || { native_wei: null, prefund_wei: null, erc20: {} };
    const ct = caveats.require_approval_above;
    if (ct.native_wei != null) {
      const cv = BigInt(ct.native_wei);
      if (base.native_wei != null && cv > base.native_wei) {
        throw attenuationError(
          `require_approval_above.native_wei (${cv}) relaxes parent threshold (${base.native_wei}).`,
        );
      }
      base.native_wei = cv;
    }
    if (ct.prefund_wei != null) {
      const cv = BigInt(ct.prefund_wei);
      if (base.prefund_wei != null && cv > base.prefund_wei) {
        throw attenuationError(
          `require_approval_above.prefund_wei (${cv}) relaxes parent threshold (${base.prefund_wei}).`,
        );
      }
      base.prefund_wei = cv;
    }
    if (ct.erc20 != null) {
      for (const [tok, capStr] of Object.entries(ct.erc20)) {
        const cv = BigInt(capStr);
        if (base.erc20[tok] != null && cv > base.erc20[tok]) {
          throw attenuationError(
            `require_approval_above.erc20[${tok}] (${cv}) relaxes parent threshold (${base.erc20[tok]}).`,
          );
        }
        base.erc20[tok] = cv;
      }
    }
    nextApproval = base;
  }

  return {
    ...parentPolicy,
    max_native_wei: nextMaxNative,
    max_erc20: nextMaxErc20,
    allow_recipients: nextAllowRecipients,
    contracts: nextContracts,
    recipient_tiers: nextRecipientTiers,
    windows: nextWindows,
    gas_limits: nextGasLimits,
    require_approval_above: nextApproval,
    allow_arbitrary_calls: nextArbitrary,
    allow_unrestricted_session: nextUnrestricted,
  };
}

export function tokenPayload(token) {
  return {
    version: Number(token.version),
    id: String(token.id),
    issuer: String(token.issuer).toLowerCase(),
    delegate: String(token.delegate).toLowerCase(),
    account: token.account ? String(token.account).toLowerCase() : '',
    chain_id: token.chain_id != null ? Number(token.chain_id) : null,
    root_policy_hash: String(token.root_policy_hash).toLowerCase(),
    parent_token_hash: String(token.parent_token_hash).toLowerCase(),
    depth: Number(token.depth),
    max_depth: Number(token.max_depth),
    epoch: Number(token.epoch || 0),
    valid_after: Number(token.valid_after),
    valid_until: Number(token.valid_until),
    caveats: token.caveats || {},
  };
}

export function delegationTokenHash(token) {
  return keccak256(Buffer.from(DELEGATION_DOMAIN + canonicalJson(tokenPayload(token)), 'utf8')).toLowerCase();
}

/**
 * Mint and sign a UCAN/Macaroon-style sub-agent DelegationToken.
 * If parentToken is omitted, mints a depth-1 root delegation bound to rootPolicyHash.
 * If parentToken is provided, mints a child hop (depth = parent.depth + 1) with
 * strictly decreasing max_depth and non-widening time bounds.
 */
export function mintDelegationToken({
  issuer,
  delegate,
  caveats = {},
  validAfter = null,
  validUntil,
  maxDepth = 0,
  parentToken = null,
  rootPolicyHash = '',
  account = '',
  chainId = null,
  epoch = 0,
  parentPolicy = null,
  signFn = null,
  keystoreFile = '',
  passwordFile = '',
  now = Date.now(),
} = {}) {
  const iss = normAddr(issuer, 'issuer', true);
  const del = normAddr(delegate, 'delegate', true);
  if (iss === del) {
    throw delegationError('DELEGATION_INVALID', 'issuer and delegate addresses must be distinct.');
  }

  const nowSec = Math.floor(Number(now) / 1000);
  const va = validAfter != null ? Number(validAfter) : nowSec;
  const vu = Number(validUntil);
  if (!Number.isInteger(va) || va < 0) {
    throw delegationError('DELEGATION_INVALID', 'validAfter must be a non-negative Unix timestamp in seconds.');
  }
  if (!Number.isInteger(vu) || vu <= va) {
    throw delegationError('DELEGATION_INVALID', 'validUntil must be an integer Unix timestamp strictly greater than validAfter.');
  }

  const md = Number(maxDepth);
  if (!Number.isInteger(md) || md < 0 || md > MAX_DELEGATION_DEPTH) {
    throw attenuationError(`max_depth must be an integer in [0, ${MAX_DELEGATION_DEPTH}].`);
  }

  let depth = 1;
  let parentTokenHash = GENESIS_PARENT_HASH;
  let rph = rootPolicyHash ? normHash32(rootPolicyHash, 'rootPolicyHash') : '';
  let acc = account ? normAddr(account, 'account', false) : '';
  let cid = chainId != null ? Number(chainId) : null;
  let ep = Number(epoch || 0);

  if (parentToken) {
    const pHash = normHash32(parentToken.token_hash, 'parentToken.token_hash');
    const pDel = normAddr(parentToken.delegate, 'parentToken.delegate', true);
    if (iss !== pDel) {
      throw delegationError(
        'DELEGATION_CHAIN_BROKEN',
        `child issuer ${iss} does not match parent delegate ${pDel}.`,
      );
    }
    const pDepth = Number(parentToken.depth);
    const pMaxDepth = Number(parentToken.max_depth);
    if (!Number.isInteger(pMaxDepth) || pMaxDepth <= 0) {
      throw attenuationError('parent token has max_depth 0 and cannot delegate further.');
    }
    depth = pDepth + 1;
    if (depth > MAX_DELEGATION_DEPTH) {
      throw attenuationError(`delegation depth ${depth} exceeds MAX_DELEGATION_DEPTH (${MAX_DELEGATION_DEPTH}).`);
    }
    if (md > pMaxDepth - 1) {
      throw attenuationError(`child max_depth ${md} must be <= parent.max_depth - 1 (${pMaxDepth - 1}).`);
    }
    if (va < Number(parentToken.valid_after)) {
      throw attenuationError(
        `child valid_after (${va}) cannot precede parent valid_after (${parentToken.valid_after}).`,
      );
    }
    if (vu > Number(parentToken.valid_until)) {
      throw attenuationError(
        `child valid_until (${vu}) cannot exceed parent valid_until (${parentToken.valid_until}).`,
      );
    }
    parentTokenHash = pHash;
    rph = normHash32(parentToken.root_policy_hash, 'parentToken.root_policy_hash');
    if (parentToken.account) {
      if (acc && acc !== String(parentToken.account).toLowerCase()) {
        throw attenuationError(`child account ${acc} cannot differ from parent account ${parentToken.account}.`);
      }
      acc = String(parentToken.account).toLowerCase();
    }
    if (parentToken.chain_id != null) {
      if (cid != null && cid !== Number(parentToken.chain_id)) {
        throw attenuationError(`child chain_id ${cid} cannot differ from parent chain_id ${parentToken.chain_id}.`);
      }
      cid = Number(parentToken.chain_id);
    }
    ep = Math.max(ep, Number(parentToken.epoch || 0));
  } else {
    if (!rph) {
      throw delegationError('DELEGATION_INVALID', 'rootPolicyHash is required for a root delegation token.');
    }
    if (depth + md > MAX_DELEGATION_DEPTH) {
      throw attenuationError(`root depth + max_depth (${depth + md}) exceeds MAX_DELEGATION_DEPTH (${MAX_DELEGATION_DEPTH}).`);
    }
  }

  const normCav = normalizeCaveats(caveats);
  if (parentPolicy) {
    // Eagerly prove attenuation monotonicity against the parent effective policy before signing.
    attenuatePolicy(parentPolicy, normCav);
  }

  const payload = {
    version: DELEGATION_VERSION,
    id: 'dlg_' + randomBytes(8).toString('hex'),
    issuer: iss,
    delegate: del,
    account: acc,
    chain_id: cid,
    root_policy_hash: rph,
    parent_token_hash: parentTokenHash,
    depth,
    max_depth: md,
    epoch: ep,
    valid_after: va,
    valid_until: vu,
    caveats: normCav,
  };

  const tokenHash = delegationTokenHash(payload);
  let signature = '';
  if (typeof signFn === 'function') {
    signature = String(signFn(tokenHash) || '').trim();
  } else if (keystoreFile && passwordFile) {
    signature = castSign(keystoreFile, passwordFile, tokenHash, { personal: true });
  } else {
    throw delegationError('DELEGATION_SIGNER_MISSING', 'Provide signFn or keystoreFile + passwordFile to sign delegation token.');
  }
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    throw delegationError('DELEGATION_INVALID', 'delegation signature must be a 65-byte 0x-hex ECDSA signature.');
  }

  return {
    ...payload,
    token_hash: tokenHash,
    signature: signature.toLowerCase(),
  };
}

// --- POSIX-locked persistence & hash-chained revocation tombstones ---

function withDelegationLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = delegationLockPath(homeDir);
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
        throw new Error(`delegation lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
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

function hashRevocationRecord(body) {
  return '0x' + createHash('sha256').update(canonicalJson(body), 'utf8').digest('hex');
}

function readRevocationsUnlocked(homeDir) {
  const p = delegationRevocationsPath(homeDir);
  if (!existsSync(p)) return { ok: true, records: [], headHash: GENESIS_HASH, error: '' };
  const lines = readFileSync(p, 'utf8')
    .split('\n')
    .filter((l) => l.trim().length > 0);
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
        error: `delegations-revoked.jsonl line ${i + 1} is not valid JSON.`,
      };
    }
    const expectedSeq = i + 1;
    if (!rec || typeof rec !== 'object' || Number(rec.seq) !== expectedSeq || rec.prev_hash !== prevHash) {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `delegations-revoked.jsonl hash chain broken at line ${i + 1}.`,
      };
    }
    const { hash, ...body } = rec;
    if (hash !== hashRevocationRecord(body)) {
      return {
        ok: false,
        records,
        headHash: prevHash,
        error: `delegations-revoked.jsonl hash mismatch at seq ${expectedSeq} (tampering detected).`,
      };
    }
    records.push(rec);
    prevHash = hash;
  }
  return { ok: true, records, headHash: prevHash, error: '' };
}

function readStoreUnlocked(homeDir) {
  const p = delegationsPath(homeDir);
  if (!existsSync(p)) return {};
  try {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
  } catch {
    throw new Error('delegations.json is corrupted (invalid JSON).');
  }
}

export function saveDelegation(token, { homeDir = defaultHome() } = {}) {
  if (!token || typeof token !== 'object') {
    throw delegationError('DELEGATION_INVALID', 'token must be an object.');
  }
  const hash = normHash32(token.token_hash, 'token.token_hash');
  return withDelegationLock(homeDir, () => {
    const store = readStoreUnlocked(homeDir);
    store[hash] = token;
    const p = delegationsPath(homeDir);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, JSON.stringify(store, null, 2) + '\n', { mode: 0o600 });
    chmodSync(p, 0o600);
    return token;
  });
}

export function getDelegation(idOrHash, { homeDir = defaultHome() } = {}) {
  const key = String(idOrHash || '').trim().toLowerCase();
  if (!key) return null;
  return withDelegationLock(homeDir, () => {
    const store = readStoreUnlocked(homeDir);
    if (store[key]) return store[key];
    for (const tok of Object.values(store)) {
      if (tok && String(tok.id || '').toLowerCase() === key) return tok;
    }
    return null;
  });
}

export function resolveDelegationChain(input, { homeDir = defaultHome() } = {}) {
  if (Array.isArray(input)) return input;
  if (input && typeof input === 'object') {
    if (Array.isArray(input.chain)) return input.chain;
    // Single token object: walk parent pointers if depth > 1
    if (input.parent_token_hash === GENESIS_PARENT_HASH) return [input];
    const chain = [input];
    let cur = input;
    while (cur.parent_token_hash && cur.parent_token_hash !== GENESIS_PARENT_HASH) {
      if (chain.length > MAX_DELEGATION_DEPTH) {
        throw attenuationError(`delegation chain exceeds MAX_DELEGATION_DEPTH (${MAX_DELEGATION_DEPTH}).`);
      }
      const parent = getDelegation(cur.parent_token_hash, { homeDir });
      if (!parent) {
        throw delegationError(
          'DELEGATION_CHAIN_BROKEN',
          `missing parent delegation token ${cur.parent_token_hash}.`,
        );
      }
      chain.unshift(parent);
      cur = parent;
    }
    return chain;
  }
  if (typeof input === 'string' && input.trim()) {
    const leaf = getDelegation(input, { homeDir });
    if (!leaf) {
      throw delegationError('DELEGATION_NOT_FOUND', `delegation "${input}" not found.`);
    }
    return resolveDelegationChain(leaf, { homeDir });
  }
  throw delegationError('DELEGATION_INVALID', 'delegation must be a token ID, token object, or array of tokens.');
}

export function verifyDelegationRevocationChain({ homeDir = defaultHome() } = {}) {
  return withDelegationLock(homeDir, () => {
    const state = readRevocationsUnlocked(homeDir);
    return {
      ok: state.ok,
      count: state.records.length,
      headHash: state.headHash,
      error: state.error,
    };
  });
}

export function isDelegationRevoked(idOrHash, { homeDir = defaultHome() } = {}) {
  const key = String(idOrHash || '').trim().toLowerCase();
  if (!key) return null;
  return withDelegationLock(homeDir, () => {
    const state = readRevocationsUnlocked(homeDir);
    if (!state.ok) {
      throw delegationError('DELEGATION_REVOCATION_CORRUPTED', state.error);
    }
    for (const r of state.records) {
      if (r.token_hash === key || (r.token_id && r.token_id.toLowerCase() === key)) {
        return r;
      }
    }
    return null;
  });
}

export function revokeDelegation(
  idOrHash,
  { reason = 'manual_revoke', actor = 'operator', homeDir = defaultHome(), now = Date.now() } = {},
) {
  const key = String(idOrHash || '').trim().toLowerCase();
  if (!key) throw delegationError('DELEGATION_INVALID', 'delegation id or token_hash is required to revoke.');

  const rec = withDelegationLock(homeDir, () => {
    const state = readRevocationsUnlocked(homeDir);
    if (!state.ok) {
      throw delegationError('DELEGATION_REVOCATION_CORRUPTED', state.error);
    }
    const store = readStoreUnlocked(homeDir);
    let token = store[key] || null;
    if (!token) {
      for (const t of Object.values(store)) {
        if (t && String(t.id || '').toLowerCase() === key) {
          token = t;
          break;
        }
      }
    }
    const tokenHash = token ? String(token.token_hash).toLowerCase() : /^0x[0-9a-f]{64}$/.test(key) ? key : '';
    const tokenId = token ? String(token.id) : !tokenHash ? key : '';
    if (!tokenHash && !tokenId) {
      throw delegationError('DELEGATION_INVALID', `invalid delegation identifier "${idOrHash}".`);
    }

    for (const r of state.records) {
      if ((tokenHash && r.token_hash === tokenHash) || (tokenId && r.token_id === tokenId)) {
        return r;
      }
    }

    const seq = state.records.length + 1;
    const body = {
      seq,
      ts: Number(now),
      prev_hash: state.headHash,
      token_hash: tokenHash,
      token_id: tokenId,
      delegate: token ? token.delegate : '',
      issuer: token ? token.issuer : '',
      reason: String(reason || 'manual_revoke'),
      actor: String(actor || 'operator'),
    };
    const full = { ...body, hash: hashRevocationRecord(body) };
    const p = delegationRevocationsPath(homeDir);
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
  });

  recordAuditSafe(
    {
      event: 'DELEGATION_REVOKED',
      actor: String(actor || 'operator'),
      decision: 'REVOKED',
      result: 'revoked',
      details: {
        token_hash: rec.token_hash,
        token_id: rec.token_id,
        delegate: rec.delegate,
        reason: rec.reason,
        seq: rec.seq,
      },
    },
    { homeDir, now },
  );

  return rec;
}

export function listDelegations({ homeDir = defaultHome(), delegate = '', issuer = '', includeRevoked = true } = {}) {
  const wantDel = delegate ? normAddr(delegate, 'delegate', false) : '';
  const wantIss = issuer ? normAddr(issuer, 'issuer', false) : '';
  return withDelegationLock(homeDir, () => {
    const store = readStoreUnlocked(homeDir);
    const revState = readRevocationsUnlocked(homeDir);
    if (!revState.ok) {
      throw delegationError('DELEGATION_REVOCATION_CORRUPTED', revState.error);
    }
    const revokedSet = new Set();
    for (const r of revState.records) {
      if (r.token_hash) revokedSet.add(r.token_hash);
      if (r.token_id) revokedSet.add(r.token_id.toLowerCase());
    }
    const out = [];
    for (const tok of Object.values(store)) {
      if (!tok) continue;
      if (wantDel && String(tok.delegate || '').toLowerCase() !== wantDel) continue;
      if (wantIss && String(tok.issuer || '').toLowerCase() !== wantIss) continue;
      const revoked =
        revokedSet.has(String(tok.token_hash || '').toLowerCase()) ||
        revokedSet.has(String(tok.id || '').toLowerCase());
      if (!includeRevoked && revoked) continue;
      out.push({ ...tok, revoked });
    }
    return out.sort((a, b) => Number(a.depth || 0) - Number(b.depth || 0) || Number(a.valid_after || 0) - Number(b.valid_after || 0));
  });
}

/**
 * Verify a complete delegation chain from the owner-signed root policy down to the leaf sub-agent.
 * Checks:
 *  1. Chain length in [1, MAX_DELEGATION_DEPTH] (and policy.delegation.max_depth if configured)
 *  2. Root hop issuer === owner, parent_token_hash === GENESIS_PARENT_HASH, root_policy_hash === policy.policyHash
 *  3. Unbroken issuer/delegate & parent_token_hash links across every hop
 *  4. Recomputed token_hash + ECDSA signature verification at every hop
 *  5. Strictly decreasing max_depth and non-widening time bounds (valid_after, valid_until)
 *  6. Current time within [valid_after, valid_until] for every hop
 *  7. Revocation tombstones (delegation revocation log + key/epoch tombstone registry) at every hop
 *  8. Strict monotonic policy attenuation at every hop (no privilege escalation)
 */
export function verifyDelegationChain(
  rawChain,
  {
    policy,
    expectedOwner = '',
    now = Date.now(),
    homeDir = defaultHome(),
    account = '',
    chainId = null,
    checkTombstones = true,
  } = {},
) {
  if (!policy || policy.missing) {
    throw delegationError('DELEGATION_INVALID', 'valid root policy is required to verify a delegation chain.');
  }
  if (policy.delegation && policy.delegation.enabled === false) {
    throw delegationError('DELEGATION_DISABLED', 'policy.delegation.enabled is false.');
  }

  const chain = resolveDelegationChain(rawChain, { homeDir });
  if (!Array.isArray(chain) || chain.length === 0) {
    throw delegationError('DELEGATION_INVALID', 'delegation chain is empty.');
  }
  const maxAllowedDepth =
    policy.delegation && policy.delegation.max_depth != null
      ? Math.min(MAX_DELEGATION_DEPTH, Number(policy.delegation.max_depth))
      : MAX_DELEGATION_DEPTH;
  if (chain.length > maxAllowedDepth) {
    throw attenuationError(
      `delegation chain length ${chain.length} exceeds maximum allowed depth ${maxAllowedDepth}.`,
    );
  }

  const owner = expectedOwner
    ? normAddr(expectedOwner, 'expectedOwner', true)
    : policy.policySigner
      ? normAddr(policy.policySigner, 'policySigner', true)
      : '';
  const rootPolicyHash = policy.policyHash ? normHash32(policy.policyHash, 'policy.policyHash') : '';
  const nowSec = Math.floor(Number(now) / 1000);
  const wantAccount = account ? normAddr(account, 'account', false) : '';
  const wantChain = chainId != null ? Number(chainId) : null;

  let effectivePolicy = policy;
  const tokenHashes = [];
  const delegates = [];
  const seenDelegates = new Set();

  for (let i = 0; i < chain.length; i++) {
    const tok = chain[i];
    if (!tok || typeof tok !== 'object' || Array.isArray(tok)) {
      throw delegationError('DELEGATION_INVALID', `hop ${i} is not a valid token object.`);
    }
    if (Number(tok.version) !== DELEGATION_VERSION) {
      throw delegationError('DELEGATION_INVALID', `hop ${i} has unsupported version ${tok.version}.`);
    }
    const iss = normAddr(tok.issuer, `hop[${i}].issuer`, true);
    const del = normAddr(tok.delegate, `hop[${i}].delegate`, true);
    if (iss === del) {
      throw delegationError('DELEGATION_INVALID', `hop ${i} issuer and delegate cannot be identical.`);
    }
    if (seenDelegates.has(del)) {
      throw delegationError('DELEGATION_CYCLE', `delegation cycle detected at hop ${i} for delegate ${del}.`);
    }
    seenDelegates.add(del);

    if (Number(tok.depth) !== i + 1) {
      throw delegationError('DELEGATION_CHAIN_BROKEN', `hop ${i} depth must be ${i + 1}, got ${tok.depth}.`);
    }
    const md = Number(tok.max_depth);
    if (!Number.isInteger(md) || md < 0 || md > MAX_DELEGATION_DEPTH) {
      throw attenuationError(`hop ${i} max_depth ${tok.max_depth} is out of range.`);
    }

    const va = Number(tok.valid_after);
    const vu = Number(tok.valid_until);
    if (!Number.isInteger(va) || !Number.isInteger(vu) || vu <= va) {
      throw delegationError('DELEGATION_INVALID', `hop ${i} has invalid time window [${va}, ${vu}].`);
    }

    // Recompute and check token_hash
    const declaredHash = normHash32(tok.token_hash, `hop[${i}].token_hash`);
    const computedHash = delegationTokenHash(tok);
    if (declaredHash !== computedHash) {
      throw delegationError(
        'DELEGATION_TAMPERED',
        `hop ${i} token_hash mismatch (expected ${computedHash}, got ${declaredHash}) — caveat or metadata was tampered with.`,
      );
    }

    // Verify ECDSA signature by hop issuer
    if (!verifyHashSignature(iss, computedHash, tok.signature, { personal: true })) {
      throw delegationError(
        'DELEGATION_FORGED',
        `hop ${i} ECDSA signature verification failed for issuer ${iss}.`,
      );
    }

    // Root vs child chain link invariants
    const tokRootHash = normHash32(tok.root_policy_hash, `hop[${i}].root_policy_hash`);
    const tokParentHash = normHash32(tok.parent_token_hash, `hop[${i}].parent_token_hash`);

    if (i === 0) {
      if (tokParentHash !== GENESIS_PARENT_HASH) {
        throw delegationError('DELEGATION_CHAIN_BROKEN', 'root hop parent_token_hash must be zero hash.');
      }
      if (owner && iss !== owner) {
        throw delegationError(
          'DELEGATION_UNTRUSTED_ROOT',
          `root delegation issuer ${iss} does not match owner ${owner}.`,
        );
      }
      if (rootPolicyHash && tokRootHash !== rootPolicyHash) {
        throw delegationError(
          'DELEGATION_POLICY_MISMATCH',
          `root delegation policy hash ${tokRootHash} does not match active policy ${rootPolicyHash}.`,
        );
      }
    } else {
      const prev = chain[i - 1];
      if (iss !== String(prev.delegate).toLowerCase()) {
        throw delegationError(
          'DELEGATION_CHAIN_BROKEN',
          `hop ${i} issuer ${iss} does not match parent delegate ${prev.delegate}.`,
        );
      }
      if (tokParentHash !== String(prev.token_hash).toLowerCase()) {
        throw delegationError(
          'DELEGATION_CHAIN_BROKEN',
          `hop ${i} parent_token_hash does not match parent token_hash.`,
        );
      }
      if (tokRootHash !== String(prev.root_policy_hash).toLowerCase()) {
        throw delegationError('DELEGATION_CHAIN_BROKEN', `hop ${i} root_policy_hash drifted from parent.`);
      }
      if (Number(prev.max_depth) <= 0) {
        throw attenuationError(`hop ${i - 1} has max_depth 0 and cannot delegate to hop ${i}.`);
      }
      if (md > Number(prev.max_depth) - 1) {
        throw attenuationError(
          `hop ${i} max_depth (${md}) must be <= parent max_depth - 1 (${Number(prev.max_depth) - 1}).`,
        );
      }
      if (va < Number(prev.valid_after)) {
        throw attenuationError(
          `hop ${i} valid_after (${va}) precedes parent valid_after (${prev.valid_after}).`,
        );
      }
      if (vu > Number(prev.valid_until)) {
        throw attenuationError(
          `hop ${i} valid_until (${vu}) extends beyond parent valid_until (${prev.valid_until}).`,
        );
      }
      if (prev.account && String(tok.account || '').toLowerCase() !== String(prev.account).toLowerCase()) {
        throw attenuationError(`hop ${i} account does not match parent pinned account ${prev.account}.`);
      }
      if (prev.chain_id != null && Number(tok.chain_id) !== Number(prev.chain_id)) {
        throw attenuationError(`hop ${i} chain_id does not match parent pinned chain_id ${prev.chain_id}.`);
      }
    }

    // Time validity check
    if (nowSec < va) {
      throw delegationError('DELEGATION_NOT_YET_VALID', `hop ${i} (${tok.id}) is not valid until ${va}.`);
    }
    if (nowSec > vu) {
      throw delegationError('DELEGATION_EXPIRED', `hop ${i} (${tok.id}) expired at ${vu} (now ${nowSec}).`);
    }

    // Revocation tombstone checks (cascades from any ancestor!)
    if (checkTombstones) {
      const revByHash = isDelegationRevoked(computedHash, { homeDir });
      if (revByHash) {
        throw delegationError(
          'DELEGATION_REVOKED',
          `hop ${i} (${tok.id}) was revoked (seq ${revByHash.seq}, reason: ${revByHash.reason}).`,
        );
      }
      const revById = isDelegationRevoked(tok.id, { homeDir });
      if (revById) {
        throw delegationError(
          'DELEGATION_REVOKED',
          `hop ${i} (${tok.id}) was revoked (seq ${revById.seq}, reason: ${revById.reason}).`,
        );
      }
      assertKeyNotRevoked(del, {
        sessionEpoch: Number(tok.epoch || 0),
        account: tok.account || wantAccount,
        homeDir,
      });
      if (i > 0) {
        assertKeyNotRevoked(iss, {
          sessionEpoch: Number(chain[i - 1].epoch || 0),
          account: tok.account || wantAccount,
          homeDir,
        });
      }
    }

    // Strict monotonic attenuation step
    effectivePolicy = attenuatePolicy(effectivePolicy, tok.caveats || {});
    tokenHashes.push(computedHash);
    delegates.push(del);
  }

  const leaf = chain[chain.length - 1];
  if (wantAccount && leaf.account && String(leaf.account).toLowerCase() !== wantAccount) {
    throw delegationError(
      'DELEGATION_SCOPE_MISMATCH',
      `delegation is pinned to account ${leaf.account}, not ${wantAccount}.`,
    );
  }
  if (wantChain != null && leaf.chain_id != null && Number(leaf.chain_id) !== wantChain) {
    throw delegationError(
      'DELEGATION_SCOPE_MISMATCH',
      `delegation is pinned to chain ${leaf.chain_id}, not ${wantChain}.`,
    );
  }

  return {
    ok: true,
    effectivePolicy,
    leaf,
    chain,
    depth: chain.length,
    tokenHashes,
    delegates,
  };
}
