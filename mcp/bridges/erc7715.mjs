/**
 * ERC-7715 (`wallet_grantPermissions` / `wallet_revokePermissions`) bridge.
 * Translates ERC-7715 permission requests to/from Blacksmith Policy Engine v2
 * documents and session-key permission sets, with operator-approved, grant-scoped revocation.
 * Zero npm dependencies.
 */
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { isAddress } from '../../onchain-ui/kernel.mjs';
import { normChain } from '../../onchain-ui/chains.mjs';
import { parsePolicyDocument } from '../policy-schema.mjs';
import { blacksmithHome, canonicalJson } from '../policy.mjs';
import { compilePolicyToSessionPerms } from '../session-merkle.mjs';
import { encodeDisableSessionExecute } from '../session.mjs';
import { encodeBumpEpoch } from '../adapters/erc7579-v07.mjs';
import { recordAuditSafe } from '../audit.mjs';
import { startSpan } from '../telemetry.mjs';

export const ERC7715_PERMISSION_TYPES = Object.freeze([
  'native-token-transfer',
  'native-token-periodic',
  'native-token-stream',
  'erc20-token-transfer',
  'erc20-token-periodic',
  'erc20-token-stream',
  'contract-call',
]);

function grantsPath(homeDir = blacksmithHome()) {
  return join(homeDir, 'erc7715-grants.json');
}

function readGrants(homeDir) {
  const p = grantsPath(homeDir);
  if (!existsSync(p)) return {};
  try {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    return j && typeof j === 'object' && !Array.isArray(j) ? j : {};
  } catch {
    return {};
  }
}

function writeGrants(homeDir, data) {
  const p = grantsPath(homeDir);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  chmodSync(p, 0o600);
}

function parseBigIntField(v, label) {
  if (v == null || v === '') throw new Error(`erc7715: ${label} is required.`);
  let n;
  try {
    n = BigInt(v);
  } catch {
    throw new Error(`erc7715: ${label} must be an integer or 0x-hex string.`);
  }
  if (n < 0n) throw new Error(`erc7715: ${label} must be non-negative.`);
  return n;
}

function periodKeyFromSeconds(sec) {
  const s = Number(sec);
  if (!Number.isInteger(s) || s <= 0) {
    throw new Error(`erc7715: periodDuration "${sec}" must be a positive integer (seconds).`);
  }
  if (s % 86400 === 0) return `${s / 86400}d`;
  if (s % 3600 === 0) return `${s / 3600}h`;
  if (s % 60 === 0) return `${s / 60}m`;
  return `${s}s`;
}

function extractSignerAddress(signer) {
  if (!signer) return '';
  if (typeof signer === 'string' && isAddress(signer)) return signer.toLowerCase();
  if (typeof signer === 'object') {
    const cand = signer.data?.id || signer.data?.address || signer.address || signer.id || '';
    if (isAddress(String(cand))) return String(cand).toLowerCase();
  }
  return '';
}

function normalizePermissionList(req) {
  if (Array.isArray(req.permissions) && req.permissions.length > 0) return req.permissions;
  if (req.permission && typeof req.permission === 'object') return [req.permission];
  throw new Error('erc7715: request must include a non-empty permission or permissions array.');
}

/**
 * Translate an ERC-7715 `wallet_grantPermissions` request into a validated
 * Blacksmith Policy Engine v2 object + Kernel session-key permission rules.
 */
export function grantPermissionsToPolicy(request, { nowSec = Math.floor(Date.now() / 1000), maxTtlSeconds = 7 * 86400 } = {}) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    throw new Error('erc7715: grant request must be an object.');
  }
  const chainId = request.chainId != null ? normChain(Number(request.chainId)) : 1;
  const expiry = Number(request.expiry);
  if (!Number.isInteger(expiry) || expiry <= nowSec) {
    throw new Error(`erc7715: expiry (${request.expiry}) must be a future Unix timestamp.`);
  }
  const ttl = expiry - nowSec;
  if (maxTtlSeconds != null && ttl > maxTtlSeconds) {
    throw new Error(`erc7715: requested TTL ${ttl}s exceeds max_session_ttl_seconds ${maxTtlSeconds}s.`);
  }

  const signerAddress = extractSignerAddress(request.signer);
  if (!signerAddress) {
    throw new Error('erc7715: signer must include a valid Ethereum address (e.g. signer.data.id).');
  }
  const account = request.address ? String(request.address).trim().toLowerCase() : '';
  if (account && !isAddress(account)) {
    throw new Error(`erc7715: invalid account address "${request.address}".`);
  }

  const perms = normalizePermissionList(request);
  // Exported lifetime limits and rolling windows constrain the same spend.
  // Only derive a lifetime fallback when no explicit transfer limit exists.
  const hasNativeCap = perms.some(p => String(p?.type || '').trim().toLowerCase() === 'native-token-transfer');
  const cappedTokens = new Set(perms.filter(p => String(p?.type || '').trim().toLowerCase() === 'erc20-token-transfer')
    .map(p => String(p.data?.tokenAddress || p.data?.token || '').trim().toLowerCase()));
  let maxNativeWei = 0n;
  const maxErc20 = {};
  const allowRecipients = new Set();
  const windows = {};
  const contracts = {};

  const ensureWin = (durKey) => {
    if (!windows[durKey]) windows[durKey] = { max_native_wei: null, max_erc20: {} };
    return windows[durKey];
  };

  for (let i = 0; i < perms.length; i++) {
    const p = perms[i];
    if (!p || typeof p !== 'object') throw new Error(`erc7715: permissions[${i}] must be an object.`);
    const type = String(p.type || '').trim().toLowerCase();
    if (!ERC7715_PERMISSION_TYPES.includes(type)) {
      throw new Error(`erc7715: unsupported permission type "${p.type}" (fail-closed).`);
    }
    const data = p.data && typeof p.data === 'object' ? p.data : {};

    if (type === 'native-token-transfer') {
      const amt = parseBigIntField(data.allowance ?? data.amount ?? data.maxAmount, `permissions[${i}].data.allowance`);
      maxNativeWei += amt;
      if (data.recipient && isAddress(data.recipient)) allowRecipients.add(data.recipient.toLowerCase());
    } else if (type === 'native-token-periodic') {
      const amt = parseBigIntField(data.periodAmount, `permissions[${i}].data.periodAmount`);
      const durKey = periodKeyFromSeconds(data.periodDuration);
      const win = ensureWin(durKey);
      win.max_native_wei = (win.max_native_wei ? BigInt(win.max_native_wei) : 0n) + amt;
      if (!hasNativeCap) maxNativeWei += amt;
      if (data.recipient && isAddress(data.recipient)) allowRecipients.add(data.recipient.toLowerCase());
    } else if (type === 'native-token-stream') {
      const rate = parseBigIntField(data.amountPerSecond, `permissions[${i}].data.amountPerSecond`);
      const initial = data.initialAmount != null ? parseBigIntField(data.initialAmount, `permissions[${i}].data.initialAmount`) : 0n;
      const maxAmt = data.maxAmount != null ? parseBigIntField(data.maxAmount, `permissions[${i}].data.maxAmount`) : initial + rate * BigInt(ttl);
      const hourly = rate * 3600n + initial;
      const win = ensureWin('1h');
      win.max_native_wei = (win.max_native_wei ? BigInt(win.max_native_wei) : 0n) + (hourly < maxAmt ? hourly : maxAmt);
      maxNativeWei += maxAmt;
      if (data.recipient && isAddress(data.recipient)) allowRecipients.add(data.recipient.toLowerCase());
    } else if (type === 'erc20-token-transfer') {
      const tok = String(data.tokenAddress || data.token || '').trim().toLowerCase();
      if (!isAddress(tok)) throw new Error(`erc7715: permissions[${i}].data.tokenAddress must be a valid address.`);
      const amt = parseBigIntField(data.allowance ?? data.amount ?? data.maxAmount, `permissions[${i}].data.allowance`);
      maxErc20[tok] = (maxErc20[tok] ? BigInt(maxErc20[tok]) : 0n) + amt;
      if (data.recipient && isAddress(data.recipient)) allowRecipients.add(data.recipient.toLowerCase());
    } else if (type === 'erc20-token-periodic') {
      const tok = String(data.tokenAddress || data.token || '').trim().toLowerCase();
      if (!isAddress(tok)) throw new Error(`erc7715: permissions[${i}].data.tokenAddress must be a valid address.`);
      const amt = parseBigIntField(data.periodAmount, `permissions[${i}].data.periodAmount`);
      const durKey = periodKeyFromSeconds(data.periodDuration);
      const win = ensureWin(durKey);
      win.max_erc20[tok] = ((win.max_erc20[tok] ? BigInt(win.max_erc20[tok]) : 0n) + amt).toString();
      if (!cappedTokens.has(tok)) maxErc20[tok] = (maxErc20[tok] ? BigInt(maxErc20[tok]) : 0n) + amt;
      if (data.recipient && isAddress(data.recipient)) allowRecipients.add(data.recipient.toLowerCase());
    } else if (type === 'erc20-token-stream') {
      const tok = String(data.tokenAddress || data.token || '').trim().toLowerCase();
      if (!isAddress(tok)) throw new Error(`erc7715: permissions[${i}].data.tokenAddress must be a valid address.`);
      const rate = parseBigIntField(data.amountPerSecond, `permissions[${i}].data.amountPerSecond`);
      const initial = data.initialAmount != null ? parseBigIntField(data.initialAmount, `permissions[${i}].data.initialAmount`) : 0n;
      const maxAmt = data.maxAmount != null ? parseBigIntField(data.maxAmount, `permissions[${i}].data.maxAmount`) : initial + rate * BigInt(ttl);
      const hourly = rate * 3600n + initial;
      const win = ensureWin('1h');
      const capped = hourly < maxAmt ? hourly : maxAmt;
      win.max_erc20[tok] = ((win.max_erc20[tok] ? BigInt(win.max_erc20[tok]) : 0n) + capped).toString();
      maxErc20[tok] = (maxErc20[tok] ? BigInt(maxErc20[tok]) : 0n) + maxAmt;
      if (data.recipient && isAddress(data.recipient)) allowRecipients.add(data.recipient.toLowerCase());
    } else if (type === 'contract-call') {
      const target = String(data.address || data.target || '').trim().toLowerCase();
      if (!isAddress(target)) throw new Error(`erc7715: permissions[${i}].data.address must be a valid contract address.`);
      const calls = Array.isArray(data.calls) && data.calls.length ? data.calls : [{ selector: data.selector, maxValue: data.maxValue, args: data.args }];
      if (!contracts[target]) contracts[target] = { selectors: {} };
      for (const c of calls) {
        const sel = String(c.selector || '').replace(/^0x/i, '').toLowerCase();
        if (!/^[0-9a-f]{8}$/.test(sel)) {
          throw new Error(`erc7715: permissions[${i}] contract-call requires a valid 4-byte selector.`);
        }
        contracts[target].selectors[sel] = {
          action: 'allow',
          ...(c.maxValue != null ? { max_value_wei: parseBigIntField(c.maxValue, 'contract-call.maxValue').toString() } : {}),
          ...(Array.isArray(c.args) ? { args: c.args } : {}),
        };
      }
      allowRecipients.add(target);
    }
  }

  const rawPolicy = {
    version: 2,
    max_native_wei: maxNativeWei.toString(),
    max_erc20: Object.fromEntries(Object.entries(maxErc20).map(([k, v]) => [k, v.toString()])),
    allow_recipients: [...allowRecipients],
    windows: Object.fromEntries(
      Object.entries(windows).map(([dur, w]) => [
        dur,
        {
          ...(w.max_native_wei != null ? { max_native_wei: w.max_native_wei.toString() } : {}),
          ...(Object.keys(w.max_erc20).length ? { max_erc20: w.max_erc20 } : {}),
        },
      ]),
    ),
    contracts,
    default_session_ttl_seconds: ttl,
    max_session_ttl_seconds: Math.max(ttl, Number(maxTtlSeconds || ttl)),
  };

  const parsedPolicy = parsePolicyDocument(rawPolicy);
  const compiledPerms = Object.keys(contracts).length > 0 ? compilePolicyToSessionPerms(parsedPolicy) : { permissions: [] };
  const sessionPermissions = Array.isArray(compiledPerms) ? compiledPerms : compiledPerms.permissions || [];
  const grantDigest =
    '0x' +
    createHash('sha256')
      .update(canonicalJson({ chainId, account, signerAddress, expiry, rawPolicy }), 'utf8')
      .digest('hex');

  return {
    grantId: `erc7715_${grantDigest.slice(2, 18)}`,
    permissionsContext: grantDigest,
    chainId,
    account,
    signerAddress,
    expiry,
    ttlSeconds: ttl,
    rawPolicy,
    policy: parsedPolicy,
    sessionPermissions,
  };
}

/**
 * Translate a Blacksmith Policy Engine v2 object back into ERC-7715 permission descriptors.
 */
export function policyToGrantPermissions(policy, { chainId = 1, signerAddress = '', account = '', expiry = 0 } = {}) {
  if (!policy || typeof policy !== 'object') {
    throw new Error('erc7715: policy object is required.');
  }
  const permissions = [];

  if (policy.max_native_wei != null && BigInt(policy.max_native_wei) > 0n) {
    permissions.push({
      type: 'native-token-transfer',
      data: { allowance: '0x' + BigInt(policy.max_native_wei).toString(16) },
    });
  }

  for (const [tok, amt] of Object.entries(policy.max_erc20 || {})) {
    if (BigInt(amt) <= 0n) continue;
    permissions.push({
      type: 'erc20-token-transfer',
      data: {
        tokenAddress: tok.toLowerCase(),
        allowance: '0x' + BigInt(amt).toString(16),
      },
    });
  }

  for (const [, win] of Object.entries(policy.windows || {})) {
    if (win.max_native_wei != null && BigInt(win.max_native_wei) > 0n) {
      permissions.push({
        type: 'native-token-periodic',
        data: {
          periodAmount: '0x' + BigInt(win.max_native_wei).toString(16),
          periodDuration: Number(win.seconds),
        },
      });
    }
    for (const [tok, amt] of Object.entries(win.max_erc20 || {})) {
      if (BigInt(amt) <= 0n) continue;
      permissions.push({
        type: 'erc20-token-periodic',
        data: {
          tokenAddress: tok.toLowerCase(),
          periodAmount: '0x' + BigInt(amt).toString(16),
          periodDuration: Number(win.seconds),
        },
      });
    }
  }

  for (const [addr, spec] of Object.entries(policy.contracts || {})) {
    const calls = Object.entries(spec.selectors || {})
      .filter(([, r]) => r.action !== 'deny')
      .map(([sel, r]) => ({
        selector: '0x' + sel,
        ...(r.max_value_wei != null ? { maxValue: '0x' + BigInt(r.max_value_wei).toString(16) } : {}),
        ...(Array.isArray(r.args) && r.args.length ? { args: r.args } : {}),
      }));
    if (calls.length) {
      permissions.push({
        type: 'contract-call',
        data: { address: addr.toLowerCase(), calls },
      });
    }
  }

  return {
    chainId: '0x' + Number(chainId).toString(16),
    ...(account ? { address: account.toLowerCase() } : {}),
    expiry: Number(expiry || Math.floor(Date.now() / 1000) + Number(policy.default_session_ttl_seconds || 3600)),
    signer: signerAddress ? { type: 'account', data: { id: signerAddress.toLowerCase() } } : null,
    permissions,
  };
}

/**
 * Handle an ERC-7715 `wallet_grantPermissions` JSON-RPC call and persist the grant.
 */
function authorize(action, grant, authority) {
  const { principal, account, chainId, approve } = authority || {};
  if (typeof principal !== 'string' || !principal.trim() || !isAddress(grant.account) ||
      !isAddress(grant.signerAddress) || grant.account !== String(account).toLowerCase() ||
      grant.chainId !== Number(chainId) || (action === 'revoke' && principal !== grant.principal) ||
      typeof approve !== 'function' || approve(structuredClone({ ...grant, action, principal })) !== true) {
    throw new Error('erc7715: operator approval required for this principal, account and chain.');
  }
  return principal;
}

export function handleWalletGrantPermissions(params, { homeDir = blacksmithHome(), now = Date.now(), maxTtlSeconds, authority } = {}) {
  const req = Array.isArray(params) ? params[0] : params;
  const span = startSpan('bridge.erc7715.grant', { homeDir, now });
  try {
    const translated = grantPermissionsToPolicy(req, {
      nowSec: Math.floor(now / 1000),
      ...(maxTtlSeconds != null ? { maxTtlSeconds } : {}),
    });
    const principal = authorize('grant', translated, authority);
    const store = readGrants(homeDir);
    if (Object.hasOwn(store, translated.permissionsContext)) throw new Error('erc7715: grant already recorded.');
    store[translated.permissionsContext] = {
      principal,
      grantId: translated.grantId,
      permissionsContext: translated.permissionsContext,
      chainId: translated.chainId,
      account: translated.account,
      signerAddress: translated.signerAddress,
      expiry: translated.expiry,
      createdAt: now,
      revoked: false,
      rawPolicy: translated.rawPolicy,
    };
    writeGrants(homeDir, store);
    recordAuditSafe(
      {
        event: 'ERC7715_GRANT',
        account: translated.account,
        chain_id: translated.chainId,
        actor: translated.signerAddress,
        decision: 'ALLOW',
        result: 'granted',
        details: {
          grant_id: translated.grantId,
          permissions_context: translated.permissionsContext,
          expiry: translated.expiry,
        },
      },
      { homeDir, now },
    );
    span.end({ status: 'OK', attributes: { chain_id: translated.chainId, grant_id: translated.grantId } });
    return {
      permissionsContext: translated.permissionsContext,
      grantId: translated.grantId,
      chainId: '0x' + translated.chainId.toString(16),
      expiry: translated.expiry,
      signer: { type: 'account', data: { id: translated.signerAddress } },
      policy: translated.rawPolicy,
      sessionPermissions: translated.sessionPermissions,
    };
  } catch (e) {
    span.end({ status: 'ERROR', message: (e && e.message) || String(e) });
    throw e;
  }
}

/**
 * Handle an ERC-7715 `wallet_revokePermissions` JSON-RPC call:
 * marks the grant revoked, leaves signer lifecycle to the operator, and returns on-chain revocation calldata.
 */
export function handleWalletRevokePermissions(
  params,
  { homeDir = blacksmithHome(), now = Date.now(), authority, validator = '' } = {},
) {
  const req = Array.isArray(params) ? params[0] : params;
  if (!req || typeof req !== 'object') throw new Error('erc7715: revoke request must be an object.');
  const ctx = String(req.permissionsContext || req.context || req.grantId || '').trim();
  if (!ctx) throw new Error('erc7715: permissionsContext or grantId is required to revoke.');

  const span = startSpan('bridge.erc7715.revoke', { homeDir, now });
  try {
    const store = readGrants(homeDir);
    let key = ctx;
    if (!Object.hasOwn(store, key)) {
      const found = Object.keys(store).find((k) => store[k] && store[k].grantId === ctx);
      if (found) key = found;
    }
    const grant = Object.hasOwn(store, key) && store[key];
    if (!grant) {
      throw new Error(`erc7715: grant "${ctx}" not found.`);
    }
    if (grant.revoked) throw new Error('erc7715: grant already revoked.');
    const actor = authorize('revoke', grant, authority);
    grant.revoked = true;
    grant.revokedAt = now;
    writeGrants(homeDir, store);

    const disableCallData =
      grant.signerAddress && isAddress(grant.signerAddress)
        ? encodeDisableSessionExecute(grant.signerAddress)
        : '';
    const bumpEpochCallData = validator
      ? encodeBumpEpoch({ validator, wrapExecute: true })
      : encodeBumpEpoch({ wrapExecute: false });

    recordAuditSafe(
      {
        event: 'ERC7715_REVOKE',
        account: grant.account || '',
        chain_id: grant.chainId,
        actor,
        decision: 'DENY',
        result: 'revoked',
        details: {
          grant_id: grant.grantId,
          permissions_context: grant.permissionsContext,
          signer: grant.signerAddress,
        },
      },
      { homeDir, now },
    );

    span.end({ status: 'OK', attributes: { grant_id: grant.grantId, chain_id: grant.chainId } });
    return {
      ok: true,
      grantId: grant.grantId,
      permissionsContext: grant.permissionsContext,
      tombstonedSigner: null,
      disableCallData,
      bumpEpochCallData,
    };
  } catch (e) {
    span.end({ status: 'ERROR', message: (e && e.message) || String(e) });
    throw e;
  }
}
