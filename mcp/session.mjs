import { checkSessionSelectors } from './session-merkle.mjs';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  SESSION_KEY_VALIDATOR,
  encodeExecute,
  encodeSessionDisableKey,
  isAddress,
} from '../onchain-ui/kernel.mjs';
import { call as rpcCall } from '../onchain-ui/rpc.mjs';
import { encryptKeystore, keccak256, privateToAddress, randomPrivateKeyBytes } from './eth-crypto.mjs';
import { blacksmithHome, loadPolicy } from './policy.mjs';
import { DEFAULT_SESSION_TTL_SECONDS, MAX_SESSION_TTL_SECONDS, resolveNamespacePolicy } from './policy-schema.mjs';
import { castKeyAddress } from './cast-sign.mjs';
import { readPassphrase, withPasswordFile } from './keystore.mjs';
import { compilePolicyToSessionPerms, sessionMerkle, sessionPermissions } from './session-merkle.mjs';
import { recordAuditSafe } from './audit.mjs';
import { evaluateAnomalies } from './monitor.mjs';
import {
  assertKeyNotRevoked,
  bumpRevocationEpoch,
  getRevocationEpoch,
  isKeyTombstoned,
  recordTombstone,
} from './tombstone.mjs';
import { activeNamespace, namespaceDir } from './namespace.mjs';

export const PERPETUAL_VALID_UNTIL = 0xfffffffffffe;
const NONCES_SEL = '0x7ecebe00';
const SESSION_DATA_SEL = '0x52721fdd';
const INVALIDATE_NONCE_SEL = keccak256(Buffer.from('invalidateNonce(uint128)')).slice(0, 10);

const sessionMemMap = new Map();

function nsKey(ns) {
  return activeNamespace(ns) || 'default';
}

export function sessionsPath(ns) {
  const clean = activeNamespace(ns);
  if (!clean && process.env.BLACKSMITH_SESSIONS) return process.env.BLACKSMITH_SESSIONS;
  return join(namespaceDir(blacksmithHome(), clean), 'sessions.json');
}

function loadDisk(ns) {
  const p = sessionsPath(ns);
  if (!existsSync(p)) return { keys: [] };
  return JSON.parse(readFileSync(p, 'utf8'));
}

function saveDisk(doc, ns) {
  const p = sessionsPath(ns);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
  chmodSync(p, 0o600);
}

export function sessionStatus(ns) {
  const clean = activeNamespace(ns);
  const doc = loadDisk(clean);
  const mem = sessionMemMap.get(nsKey(clean));
  const unlocked = !!(mem && mem.until > Date.now());
  return {
    path: sessionsPath(clean),
    ...(clean ? { namespace: clean } : {}),
    count: (doc.keys || []).length,
    unlocked,
    active: unlocked
      ? { address: mem.address, unrestricted: mem.unrestricted, validUntil: mem.validUntil }
      : (doc.keys || []).map((k) => ({ address: '0x' + k.keystore.address, validUntil: k.validUntil, unrestricted: k.unrestricted })),
  };
}

function loadPolicyBestEffort(policyOpts, required) {
  if (required) return loadPolicy(policyOpts);
  try {
    return loadPolicy(policyOpts);
  } catch {
    return null;
  }
}

function resolveSessionValidUntil(opts, pol) {
  const nowSec = Math.floor((opts.now != null ? Number(opts.now) : Date.now()) / 1000);
  const defaultTtl =
    pol && pol.default_session_ttl_seconds != null ? Number(pol.default_session_ttl_seconds) : DEFAULT_SESSION_TTL_SECONDS;
  const maxTtl =
    pol && pol.max_session_ttl_seconds != null ? Number(pol.max_session_ttl_seconds) : MAX_SESSION_TTL_SECONDS;
  const allowPerpetual = Boolean(pol && pol.allow_perpetual_session === true);

  if (opts.perpetual === true || Number(opts.validUntil) === PERPETUAL_VALID_UNTIL) {
    if (!allowPerpetual) {
      throw new Error(
        'Perpetual session keys are disabled by default. Set allow_perpetual_session: true in policy.json to opt in.',
      );
    }
    return PERPETUAL_VALID_UNTIL;
  }

  if (opts.ttlSeconds != null && opts.ttlSeconds !== '') {
    const ttl = Number(opts.ttlSeconds);
    if (!Number.isInteger(ttl) || ttl <= 0) {
      throw new Error('session ttlSeconds must be a positive integer.');
    }
    if (ttl > maxTtl) {
      throw new Error(`Session TTL ${ttl}s exceeds max_session_ttl_seconds (${maxTtl}s).`);
    }
    return nowSec + ttl;
  }

  if (opts.validUntil != null && opts.validUntil !== '') {
    const vu = Number(opts.validUntil);
    if (!Number.isInteger(vu) || vu <= nowSec) {
      throw new Error('session validUntil must be a Unix timestamp in the future.');
    }
    if (vu - nowSec > maxTtl) {
      throw new Error(
        `Session validUntil (${vu - nowSec}s from now) exceeds max_session_ttl_seconds (${maxTtl}s).`,
      );
    }
    return vu;
  }

  const effectiveDefault = Math.min(defaultTtl, maxTtl);
  return nowSec + effectiveDefault;
}

export function sessionEnableTouches(session) {
  return sessionPermissions(session).map(({ target, sig }) => ({
    to: target,
    data: '0x' + String(sig).replace(/^0x/i, '').toLowerCase(),
  }));
}

export function sessionCreate(opts = {}) {
  const pass = opts.pass || readPassphrase();
  if (!pass) throw new Error('Set BLACKSMITH_KEYSTORE_PASS_FILE (mode 0600).');
  const needStrictPolicy = opts.unrestricted === true || opts.fromPolicy === true;
  const ns = activeNamespace(opts.namespace);
  const pol = resolveNamespacePolicy(loadPolicyBestEffort(opts.policyOpts, needStrictPolicy), ns);
  if (opts.unrestricted === true && !pol.allow_unrestricted_session) {
    throw new Error('An unrestricted session key is owner-equivalent on chain. Set allow_unrestricted_session true in policy.json to create one.');
  }

  const validUntil = resolveSessionValidUntil(opts, pol);

  let compiled = null;
  let permissions = Array.isArray(opts.permissions) && opts.permissions.length ? opts.permissions : null;
  if (opts.fromPolicy === true && !permissions) {
    compiled = compilePolicyToSessionPerms(pol, { validAfter: opts.validAfter || 0 });
    permissions = compiled.permissions;
    if (!permissions.length) {
      throw new Error('policy.json has no compilable on-chain session permissions (add contracts.<addr>.selectors or max_erc20 + allow_recipients).');
    }
  }

  let normalizedPerms = null;
  let targets = Array.isArray(opts.targets) ? opts.targets : [];
  let sels = Array.isArray(opts.selectors) ? opts.selectors : [];
  if (permissions) {
    normalizedPerms = sessionPermissions({ permissions }).map((p) => ({
      index: p.index,
      target: p.target,
      sig: p.sig,
      valueLimit: p.valueLimit.toString(),
      rules: p.rules,
      executionRule: p.executionRule,
      operation: p.operation,
    }));
    if (!targets.length) targets = [...new Set(normalizedPerms.map((p) => p.target))];
    if (!sels.length) sels = [...new Set(normalizedPerms.map((p) => p.sig))];
  }

  if (!targets.length || !sels.length) {
    throw new Error('Pass targets and selectors. Session enable runs a call to a target with its selector, so even an unrestricted session needs one.');
  }
  checkSessionSelectors([...sels, ...(normalizedPerms || []).map(p => p.sig)]);
  for (const sig of sels) {
    const hex = String(sig).replace(/^0x/i, '').toLowerCase();
    if (!/^[0-9a-f]{8}$/.test(hex) || hex === '00000000') {
      throw new Error('A session selector must be 4 bytes and not empty. The on-chain checker reads data[0:4] and reverts on shorter calldata.');
    }
  }
  const raw = randomPrivateKeyBytes();
  let address;
  let keystore;
  try {
    address = privateToAddress(raw);
    keystore = encryptKeystore(raw, pass, address);
  } finally {
    raw.fill(0);
  }
  const account = opts.account && isAddress(opts.account) ? opts.account.toLowerCase() : '';
  const epoch = getRevocationEpoch({ account });
  assertKeyNotRevoked(address, { sessionEpoch: epoch, account });
  const rec = {
    schemaVersion: normalizedPerms ? 2 : 1,
    keystore,
    unrestricted: opts.unrestricted === true,
    targets,
    selectors: sels,
    ...(normalizedPerms ? { permissions: normalizedPerms } : {}),
    valueLimit: opts.valueLimit != null ? String(opts.valueLimit) : null,
    validAfter: opts.validAfter || 0,
    validUntil,
    epoch,
    ...(account ? { account } : {}),
    ...(ns ? { namespace: ns } : {}),
    created: opts.now != null ? Number(opts.now) : Date.now(),
  };
  const doc = loadDisk(ns);
  doc.keys = doc.keys || [];
  doc.keys.push(rec);
  saveDisk(doc, ns);
  return {
    address,
    unrestricted: rec.unrestricted,
    validUntil: rec.validUntil,
    epoch,
    ...(ns ? { namespace: ns } : {}),
    ...(normalizedPerms ? { permissionsCount: normalizedPerms.length } : {}),
    ...(compiled ? { warnings: compiled.warnings } : {}),
  };
}

function enforceTombstoneOrTrip(address, { sessionEpoch, account, ns, stage }) {
  try {
    assertKeyNotRevoked(address, { sessionEpoch, account });
  } catch (e) {
    recordAuditSafe({
      event: 'TOMBSTONE_VIOLATION',
      account: account || '',
      actor: `session:${String(address || '').toLowerCase()}`,
      namespace: ns || '',
      decision: 'DENY',
      result: 'tombstone_blocked',
      details: {
        stage,
        session: String(address || '').toLowerCase(),
        session_epoch: sessionEpoch ?? 0,
        reason: (e && e.message) || String(e),
      },
    });
    try {
      evaluateAnomalies({ policy: loadPolicyBestEffort(null, false) });
    } catch {
    }
    throw e;
  }
}

export function sessionImport(rec, opts = {}) {
  if (!rec || typeof rec !== 'object' || !rec.keystore || !rec.keystore.address) {
    throw new Error('sessionImport requires a session record with keystore.address.');
  }
  const addr = ('0x' + String(rec.keystore.address).replace(/^0x/i, '')).toLowerCase();
  const ns = activeNamespace(opts.namespace || rec.namespace);
  const account = (opts.account || rec.account || '').toLowerCase();
  const keyEpoch = rec.epoch != null ? Number(rec.epoch) : 0;
  enforceTombstoneOrTrip(addr, { sessionEpoch: keyEpoch, account, ns, stage: 'session_import' });
  const doc = loadDisk(ns);
  doc.keys = doc.keys || [];
  if (!doc.keys.some((k) => ('0x' + String(k.keystore.address).replace(/^0x/i, '')).toLowerCase() === addr)) {
    doc.keys.push({ ...rec, epoch: keyEpoch });
    saveDisk(doc, ns);
  }
  return { address: addr, epoch: keyEpoch, ...(ns ? { namespace: ns } : {}) };
}

export function sessionUnlock(address, ns) {
  if (!readPassphrase()) throw new Error('Set BLACKSMITH_KEYSTORE_PASS_FILE (mode 0600) to decrypt session keys.');
  const clean = activeNamespace(ns);
  const want = address ? String(address).toLowerCase() : '';
  const doc = loadDisk(clean);
  const rec = (doc.keys || []).find((k) => !want || ('0x' + k.keystore.address).toLowerCase() === want);
  if (!rec) throw new Error('No session key on disk. session_create first.');
  const recAddr = ('0x' + String(rec.keystore.address).replace(/^0x/i, '')).toLowerCase();
  const recEpoch = rec.epoch != null ? Number(rec.epoch) : 0;
  const recAccount = rec.account ? String(rec.account).toLowerCase() : '';
  enforceTombstoneOrTrip(recAddr, { sessionEpoch: recEpoch, account: recAccount, ns: clean, stage: 'session_unlock' });
  const seen = withSessionFile(rec, (file, pw) => castKeyAddress(file, pw));
  enforceTombstoneOrTrip(seen, { sessionEpoch: recEpoch, account: recAccount, ns: clean, stage: 'session_unlock' });
  const mem = {
    address: seen,
    unrestricted: rec.unrestricted,
    targets: rec.targets,
    selectors: rec.selectors,
    ...(rec.permissions ? { permissions: rec.permissions } : {}),
    valueLimit: rec.valueLimit,
    validAfter: rec.validAfter,
    validUntil: rec.validUntil,
    epoch: recEpoch,
    ...(recAccount ? { account: recAccount } : {}),
    ...(clean ? { namespace: clean } : {}),
    until: Date.now() + (Number(process.env.BLACKSMITH_UNLOCK_TTL_MS) || 15 * 60 * 1000),
  };
  sessionMemMap.set(nsKey(clean), mem);
  return mem.address;
}

export function unlockedSession(ns) {
  const mem = sessionMemMap.get(nsKey(ns));
  if (!mem || mem.until <= Date.now()) return null;
  return {
    address: mem.address,
    unrestricted: mem.unrestricted,
    targets: mem.targets,
    selectors: mem.selectors,
    ...(mem.permissions ? { permissions: mem.permissions } : {}),
    valueLimit: mem.valueLimit,
    validAfter: mem.validAfter,
    validUntil: mem.validUntil,
    epoch: mem.epoch != null ? Number(mem.epoch) : 0,
    ...(mem.account ? { account: mem.account } : {}),
    ...(mem.namespace ? { namespace: mem.namespace } : {}),
  };
}

function withSessionFile(rec, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-sess-'));
  const file = join(dir, 'key.json');
  writeFileSync(file, JSON.stringify(rec.keystore) + '\n', { mode: 0o600 });
  chmodSync(file, 0o600);
  try {
    return withPasswordFile((pw) => fn(file, pw));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function withUnlockedSession(fn, ns) {
  const clean = activeNamespace(ns);
  const mem = sessionMemMap.get(nsKey(clean));
  if (!mem || mem.until <= Date.now()) throw new Error('Unlock a session key before signing.');
  enforceTombstoneOrTrip(mem.address, {
    sessionEpoch: mem.epoch != null ? Number(mem.epoch) : 0,
    account: mem.account || '',
    ns: clean,
    stage: 'session_sign',
  });
  const doc = loadDisk(clean);
  const want = mem.address.toLowerCase();
  const rec = (doc.keys || []).find((k) => ('0x' + k.keystore.address).toLowerCase() === want);
  if (!rec) throw new Error('Unlocked session key is no longer on disk.');
  return withSessionFile(rec, fn);
}

export function sessionRevokeLocal(address, ns, opts = {}) {
  const clean = activeNamespace(ns);
  const doc = loadDisk(clean);
  const want = String(address).toLowerCase().replace(/^0x/, '');
  const fullAddr = '0x' + want;
  doc.keys = (doc.keys || []).filter((k) => String(k.keystore.address || '').replace(/^0x/i, '').toLowerCase() !== want);
  saveDisk(doc, clean);
  const mem = sessionMemMap.get(nsKey(clean));
  if (mem && mem.address.replace(/^0x/, '').toLowerCase() === want) sessionLock(clean);
  if (isAddress(fullAddr)) {
    recordTombstone({
      address: fullAddr,
      account: opts.account || '',
      namespace: clean,
      reason: opts.reason || 'manual_revoke',
      actor: opts.actor || 'operator',
      txHash: opts.txHash || '',
      now: opts.now != null ? Number(opts.now) : Date.now(),
    });
  }
}

export function sessionListLocal(ns) {
  const clean = activeNamespace(ns);
  const doc = loadDisk(clean);
  return (doc.keys || []).map((k) => ({
    address: ('0x' + String(k.keystore.address || '').replace(/^0x/i, '')).toLowerCase(),
    unrestricted: Boolean(k.unrestricted),
    targets: k.targets || [],
    selectors: k.selectors || [],
    ...(k.permissions ? { permissions: k.permissions } : {}),
    valueLimit: k.valueLimit ?? null,
    validAfter: Number(k.validAfter || 0),
    validUntil: Number(k.validUntil || 0),
    epoch: k.epoch != null ? Number(k.epoch) : 0,
    ...(k.account ? { account: String(k.account).toLowerCase() } : {}),
    ...(clean ? { namespace: clean } : {}),
    created: Number(k.created || 0),
  }));
}

export function sessionDropAllLocal(ns, opts = {}) {
  const clean = activeNamespace(ns);
  const existing = sessionListLocal(clean);
  const dropped = existing.map((k) => k.address);
  saveDisk({ keys: [] }, clean);
  sessionLock(clean);
  const now = opts.now != null ? Number(opts.now) : Date.now();
  for (const addr of dropped) {
    if (isAddress(addr)) {
      recordTombstone({
        address: addr,
        account: opts.account || '',
        namespace: clean,
        reason: opts.reason || 'drop_all_sessions',
        actor: opts.actor || 'operator',
        now,
      });
    }
  }
  if (opts.bumpEpoch === true) {
    bumpRevocationEpoch({
      account: opts.account || '',
      namespace: clean,
      reason: opts.reason || 'drop_all_sessions',
      actor: opts.actor || 'operator',
      now,
    });
  }
  return dropped;
}

export function sessionLock(ns) {
  if (ns === '*') {
    sessionMemMap.clear();
    return;
  }
  sessionMemMap.delete(nsKey(ns));
}

function encodeDisableValidatorCall(sessionKey) {
  const body = String(encodeSessionDisableKey(sessionKey)).replace(/^0x/i, '').toLowerCase();
  const pad = (64 - (body.length % 64)) % 64;
  return (
    '0x8fc925aa' +
    BigInt(32).toString(16).padStart(64, '0') +
    BigInt(body.length / 2).toString(16).padStart(64, '0') +
    body +
    '0'.repeat(pad)
  );
}

export function encodeDisableSessionExecute(sessionKey) {
  return encodeExecute(SESSION_KEY_VALIDATOR, 0n, encodeDisableValidatorCall(sessionKey));
}

export function encodeInvalidateNonceCall(nonce) {
  const n = BigInt(nonce);
  if (n < 0n || n > (1n << 128n) - 1n) {
    throw new Error('invalidateNonce requires a uint128 value.');
  }
  return INVALIDATE_NONCE_SEL + n.toString(16).padStart(64, '0');
}

export function encodeInvalidateNonceExecute(nonce) {
  return encodeExecute(SESSION_KEY_VALIDATOR, 0n, encodeInvalidateNonceCall(nonce));
}

export function decodeNoncesResult(rawHex) {
  if (typeof rawHex !== 'string' || !/^0x[0-9a-f]{128}$/i.test(rawHex)) {
    throw new Error('Invalid session nonces response.');
  }
  const clean = rawHex.slice(2);
  return {
    lastNonce: BigInt('0x' + clean.slice(0, 64)),
    invalidNonce: BigInt('0x' + clean.slice(64, 128)),
  };
}

export function decodeSessionDataResult(rawHex) {
  if (typeof rawHex !== 'string' || !/^0x[0-9a-f]{320}$/i.test(rawHex)) {
    throw new Error('Invalid session data response.');
  }
  const clean = rawHex.slice(2);
  return {
    merkleRoot: '0x' + clean.slice(0, 64).toLowerCase(),
    validAfter: Number(BigInt('0x' + clean.slice(64, 128))),
    validUntil: Number(BigInt('0x' + clean.slice(128, 192))),
    paymaster: '0x' + clean.slice(192 + 24, 256).toLowerCase(),
    nonce: BigInt('0x' + clean.slice(256, 320)),
  };
}

function expectedMerkleRootForLocal(rec) {
  if (rec.unrestricted) return '0x' + '00'.repeat(32);
  try {
    return String(sessionMerkle(rec).root || '').toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Compare local sessions.json keys (plus any extraKeys to inspect) against on-chain
 * SessionKeyValidator state (nonces + sessionData) and flag drift, expiry, or orphaned keys.
 */
export async function reconcileSessions({
  account,
  chainId = null,
  namespace,
  extraKeys = [],
  callFn = rpcCall,
  now = Date.now(),
  homeDir = blacksmithHome(),
} = {}) {
  const aa = String(account || '').trim().toLowerCase();
  if (!isAddress(aa)) throw new Error('reconcileSessions requires a valid Kernel account address.');

  const nowSec = Math.floor(Number(now) / 1000);
  const localKeys = sessionListLocal(namespace);
  const localMap = new Map(localKeys.map((k) => [k.address, k]));

  const allKeys = new Set(localMap.keys());
  for (const k of Array.isArray(extraKeys) ? extraKeys : []) {
    const a = String(k || '').trim().toLowerCase();
    if (!isAddress(a)) throw new Error(`reconcileSessions: invalid extra key address "${k}".`);
    allKeys.add(a);
  }

  const noncesRaw = await callFn(SESSION_KEY_VALIDATOR, NONCES_SEL + aa.slice(2).padStart(64, '0'));
  const { lastNonce, invalidNonce } = decodeNoncesResult(noncesRaw);

  const entries = [];
  for (const addr of allKeys) {
    const local = localMap.get(addr) || null;
    const dataHex = await callFn(
      SESSION_KEY_VALIDATOR,
      SESSION_DATA_SEL + addr.slice(2).padStart(64, '0') + aa.slice(2).padStart(64, '0'),
    );
    const onchain = decodeSessionDataResult(dataHex);
    const enabledOnChain = onchain.validUntil > 0 && onchain.nonce > invalidNonce;
    const onChainExpired = enabledOnChain && onchain.validUntil < PERPETUAL_VALID_UNTIL && nowSec > onchain.validUntil;
    const localExpired = local ? local.validUntil < PERPETUAL_VALID_UNTIL && nowSec > local.validUntil : false;
    const tombstoned = isKeyTombstoned(addr, { homeDir });

    let status = 'active_synced';
    let drift = false;
    let detail = '';

    if (tombstoned && enabledOnChain) {
      status = 'tombstoned_onchain_active';
      drift = true;
      detail = `Locally tombstoned (seq ${tombstoned.seq}, reason: ${tombstoned.reason || 'revoked'}) but still enabled on-chain. Disable on-chain immediately.`;
    } else if (!local) {
      if (enabledOnChain && !onChainExpired) {
        status = 'orphaned_onchain_active';
        drift = true;
        detail = 'Enabled and unexpired on-chain, but absent from local sessions.json. Revoke on-chain.';
      } else if (enabledOnChain && onChainExpired) {
        status = 'stale_expired_onchain';
        drift = true;
        detail = 'Expired on-chain and absent locally, but storage still present. Disable on-chain to clean up.';
      } else {
        status = 'revoked_onchain';
        drift = false;
        detail = 'Not enabled on-chain and not present locally.';
      }
    } else if (!enabledOnChain) {
      if (localExpired) {
        status = 'stale_expired_local';
        drift = true;
        detail = 'Expired locally and not active on-chain. Remove from sessions.json.';
      } else if (onchain.validUntil > 0 && onchain.nonce <= invalidNonce) {
        status = 'revoked_onchain';
        drift = true;
        detail = `Invalidated on-chain (nonce ${onchain.nonce} <= invalidNonce ${invalidNonce}). Remove locally.`;
      } else {
        status = 'local_only_not_enabled';
        drift = true;
        detail = 'Present in sessions.json but not enabled on-chain.';
      }
    } else if (onChainExpired) {
      status = 'stale_expired_onchain';
      drift = true;
      detail = `Expired on-chain at ${onchain.validUntil} (now ${nowSec}). Disable on-chain and remove locally.`;
    } else {
      const wantRoot = expectedMerkleRootForLocal(local);
      if (wantRoot && onchain.merkleRoot !== wantRoot) {
        status = 'drift_merkle_mismatch';
        drift = true;
        detail = `Local merkleRoot ${wantRoot} does not match on-chain ${onchain.merkleRoot}.`;
      } else if (onchain.validUntil !== local.validUntil || onchain.validAfter !== local.validAfter) {
        status = 'drift_ttl_mismatch';
        drift = true;
        detail = `Local validity [${local.validAfter}, ${local.validUntil}] differs from on-chain [${onchain.validAfter}, ${onchain.validUntil}].`;
      } else {
        status = 'active_synced';
        drift = false;
        detail = 'Local session matches on-chain SessionKeyValidator state.';
      }
    }

    const needsDisable =
      status === 'tombstoned_onchain_active' ||
      status === 'orphaned_onchain_active' ||
      status === 'stale_expired_onchain' ||
      status === 'drift_merkle_mismatch' ||
      status === 'drift_ttl_mismatch';

    entries.push({
      session: addr,
      status,
      drift,
      detail,
      local: local
        ? {
            unrestricted: local.unrestricted,
            validAfter: local.validAfter,
            validUntil: local.validUntil,
            merkleRoot: expectedMerkleRootForLocal(local),
          }
        : null,
      onchain: {
        enabled: enabledOnChain,
        expired: onChainExpired,
        merkleRoot: onchain.merkleRoot,
        validAfter: onchain.validAfter,
        validUntil: onchain.validUntil,
        paymaster: onchain.paymaster,
        nonce: onchain.nonce.toString(),
      },
      ...(needsDisable ? { disable_calldata: encodeDisableSessionExecute(addr) } : {}),
    });
  }

  const summary = {
    total: entries.length,
    synced: entries.filter((e) => e.status === 'active_synced').length,
    drifted: entries.filter((e) => e.drift).length,
    orphaned_onchain: entries.filter((e) => e.status === 'orphaned_onchain_active').length,
    stale: entries.filter((e) => e.status === 'stale_expired_local' || e.status === 'stale_expired_onchain').length,
  };
  const hasDrift = summary.drifted > 0;

  recordAuditSafe(
    {
      event: 'SESSION_RECONCILE',
      chain_id: chainId,
      account: aa,
      actor: 'system',
      decision: hasDrift ? 'DRIFT' : 'OK',
      result: hasDrift ? 'drift_detected' : 'synced',
      details: summary,
    },
    { homeDir, now },
  );

  return {
    account: aa,
    chainId,
    lastNonce: lastNonce.toString(),
    invalidNonce: invalidNonce.toString(),
    hasDrift,
    summary,
    entries,
  };
}
