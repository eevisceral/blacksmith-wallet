import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { ECDSA_VALIDATOR, SESSION_KEY_VALIDATOR, isAddress, isEnableOp, requiredPrefund } from '../onchain-ui/kernel.mjs';
import { keccak256 } from './eth-crypto.mjs';
import { castKeyAddress, castSign, castVerify } from './cast-sign.mjs';
import {
  DISABLE_SEL,
  decodeCallData,
  decodeKnownInnerCall,
} from './tools-decode.mjs';
import {
  permissionMatchesCall,
  sessionPermissions,
} from './session-merkle.mjs';
import {
  emptyPolicy,
  evaluateApprovalTriggers,
  parseDurationSeconds,
  parsePolicyDocument,
  resolveNamespacePolicy,
} from './policy-schema.mjs';
import { activeNamespace, namespaceDir } from './namespace.mjs';

export { parseDurationSeconds, resolveNamespacePolicy };
import {
  aggregateRevertedGas,
  aggregateWindow,
  appendLedgerRecord,
  buildLifetimeBook,
  readLedgerRecords,
  readLegacySpend,
  resolveActiveEntries,
  serializeMove,
  withSpendLock,
  writeLegacySpend,
} from './spend-ledger.mjs';
import { validatePaymasterPolicy } from './paymaster.mjs';
import {
  assertIntegrityManifest,
  computeIntegrityManifest,
  policyV2EnvelopeHash,
} from './integrity.mjs';
import { attenuatePolicy, verifyDelegationChain } from './delegation.mjs';
import { checkGlobalBudget, recordGlobalBudgetEntry } from './global-budget.mjs';
import { recordGasSpent, recordPolicyDecision } from './telemetry.mjs';

const drySeen = new Map();
const POLICY_SIG_DOMAIN = 'blacksmith-policy-v1\n';

export function blacksmithHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function policyPath() {
  return process.env.BLACKSMITH_POLICY || join(blacksmithHome(), 'policy.json');
}

export function policySigPath(p = policyPath()) {
  return p + '.sig';
}

export function canonicalJson(value) {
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

export function policyCanonicalHash(obj) {
  return keccak256(Buffer.from(POLICY_SIG_DOMAIN + canonicalJson(obj), 'utf8'));
}

export function resolvePolicyOwner(explicitOwner) {
  const direct = String(explicitOwner || process.env.BLACKSMITH_POLICY_OWNER || '').trim();
  if (direct) {
    if (!isAddress(direct)) throw new Error('policy: invalid BLACKSMITH_POLICY_OWNER address.');
    return direct.toLowerCase();
  }
  const ksPath = process.env.BLACKSMITH_KEYSTORE || join(blacksmithHome(), 'keystore.json');
  if (existsSync(ksPath)) {
    try {
      const addr = '0x' + String(JSON.parse(readFileSync(ksPath, 'utf8')).address || '').replace(/^0x/i, '');
      if (isAddress(addr)) return addr.toLowerCase();
    } catch {
    }
  }
  return '';
}

export function signPolicyFile({
  policyFile = policyPath(),
  sigFile = policySigPath(policyFile),
  keystoreFile = process.env.BLACKSMITH_KEYSTORE || join(blacksmithHome(), 'keystore.json'),
  passwordFile,
  version = 1,
  pinIntegrity = false,
  rootDir,
  files,
} = {}) {
  if (!existsSync(policyFile)) throw new Error(`policy: ${policyFile} does not exist.`);
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(policyFile, 'utf8'));
  } catch {
    throw new Error('policy.json is not valid JSON.');
  }
  const sigVersion = pinIntegrity || Number(version) === 2 ? 2 : 1;
  const hash = policyCanonicalHash(parsed);
  const signer = castKeyAddress(keystoreFile, passwordFile).toLowerCase();

  let doc;
  let manifestHash = '';
  let envelopeHash = '';
  let fileCount = 0;

  if (sigVersion === 2) {
    const manifest = computeIntegrityManifest({ rootDir, files });
    manifestHash = manifest.manifestHash;
    fileCount = manifest.fileCount;
    envelopeHash = policyV2EnvelopeHash(hash, manifestHash);
    const signature = castSign(keystoreFile, passwordFile, envelopeHash, { personal: true });
    doc = {
      version: 2,
      signer,
      hash,
      manifestHash,
      envelopeHash,
      integrity: {
        version: manifest.version,
        algorithm: manifest.algorithm,
        files: manifest.files,
      },
      signature,
    };
  } else {
    const signature = castSign(keystoreFile, passwordFile, hash, { personal: true });
    doc = {
      version: 1,
      signer,
      hash,
      signature,
    };
  }

  mkdirSync(dirname(sigFile), { recursive: true });
  writeFileSync(sigFile, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
  chmodSync(sigFile, 0o600);
  return {
    sigPath: sigFile,
    version: sigVersion,
    signer,
    hash,
    ...(sigVersion === 2 ? { manifestHash, envelopeHash, fileCount } : {}),
  };
}

export function verifyPolicySignature(
  parsed,
  {
    policyFile = policyPath(),
    sigFile = policySigPath(policyFile),
    expectedOwner,
    rootDir,
    requireIntegrityManifest = false,
    skipIntegrityCheck = false,
  } = {},
) {
  const owner = resolvePolicyOwner(expectedOwner);
  if (!owner) {
    throw new Error('policy: signature verification requires an owner address (owner keystore or BLACKSMITH_POLICY_OWNER).');
  }
  if (!existsSync(sigFile)) {
    throw new Error(`policy: missing ${sigFile}. Sign policy.json with the owner keystore (node mcp/keystore-cli.mjs sign-policy).`);
  }
  let raw;
  try {
    raw = readFileSync(sigFile, 'utf8').trim();
  } catch {
    throw new Error(`policy: unable to read ${sigFile}.`);
  }
  let doc = null;
  let signature = '';
  let declaredHash = '';
  let declaredSigner = '';
  let sigVersion = 1;
  if (raw.startsWith('{')) {
    try {
      doc = JSON.parse(raw);
    } catch {
      throw new Error('policy: policy.json.sig is not valid JSON.');
    }
    sigVersion = doc.version != null ? Number(doc.version) : 1;
    if (sigVersion !== 1 && sigVersion !== 2) {
      throw new Error(`policy: unsupported policy.json.sig version ${doc.version} (expected 1 or 2).`);
    }
    signature = String(doc.signature || '').trim();
    declaredHash = String(doc.hash || '').trim().toLowerCase();
    declaredSigner = String(doc.signer || '').trim().toLowerCase();
  } else {
    signature = raw;
  }
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    throw new Error('policy: policy.json.sig does not contain a valid 65-byte ECDSA signature.');
  }
  const hash = policyCanonicalHash(parsed).toLowerCase();
  if (declaredHash && declaredHash !== hash) {
    throw new Error('policy: policy.json hash mismatch against policy.json.sig — policy.json was modified after signing.');
  }
  if (declaredSigner && declaredSigner !== owner) {
    throw new Error(`policy: policy.json.sig signer ${declaredSigner} does not match expected owner ${owner}.`);
  }

  const mustPin =
    requireIntegrityManifest === true ||
    (parsed && parsed.require_integrity_manifest === true) ||
    process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST === '1';

  if (sigVersion === 2) {
    const manifestHash = String((doc && doc.manifestHash) || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(manifestHash)) {
      const err = new Error('INTEGRITY_MISMATCH: policy.json.sig v2 is missing a valid manifestHash.');
      err.code = 'INTEGRITY_MISMATCH';
      throw err;
    }
    const expectedEnvelope = policyV2EnvelopeHash(hash, manifestHash);
    const declaredEnvelope = String((doc && doc.envelopeHash) || '').trim().toLowerCase();
    if (declaredEnvelope && declaredEnvelope !== expectedEnvelope) {
      const err = new Error('INTEGRITY_MISMATCH: policy.json.sig v2 envelopeHash mismatch.');
      err.code = 'INTEGRITY_MISMATCH';
      throw err;
    }
    if (!castVerify(owner, expectedEnvelope, signature, { personal: true })) {
      throw new Error('policy: policy.json.sig v2 signature verification failed — policy.json or integrity manifest may have been tampered with.');
    }
    let integrityRes = null;
    if (!skipIntegrityCheck) {
      const pinned = doc && doc.integrity && typeof doc.integrity === 'object' ? doc.integrity : null;
      integrityRes = assertIntegrityManifest(
        { manifestHash, files: pinned ? pinned.files : null },
        { rootDir },
      );
    }
    return {
      version: 2,
      signer: owner,
      hash,
      manifestHash,
      envelopeHash: expectedEnvelope,
      integrityVerified: !skipIntegrityCheck,
      fileCount: integrityRes ? integrityRes.fileCount : 0,
      sigPath: sigFile,
    };
  }

  if (mustPin) {
    const err = new Error(
      'INTEGRITY_MISMATCH: policy.json.sig is v1, but require_integrity_manifest requires a v2 integrity-pinned signature (node mcp/keystore-cli.mjs sign-policy --v2).',
    );
    err.code = 'INTEGRITY_MISMATCH';
    throw err;
  }

  if (!castVerify(owner, hash, signature, { personal: true })) {
    throw new Error('policy: policy.json.sig signature verification failed — policy.json may have been tampered with.');
  }
  return {
    version: 1,
    signer: owner,
    hash,
    manifestHash: '',
    integrityVerified: false,
    fileCount: 0,
    sigPath: sigFile,
  };
}

export function loadPolicy(opts = {}) {
  const p = opts.policyFile || policyPath();
  const requireSigned = opts.requireSignedPolicy === true || process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY === '1';
  const requireIntegrity =
    opts.requireIntegrityManifest === true || process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST === '1';
  if (!existsSync(p)) {
    if (requireSigned || requireIntegrity) {
      throw new Error('policy: no policy.json. Create and sign policy.json with the owner key before running signerd.');
    }
    return emptyPolicy(p);
  }
  let j;
  try {
    j = JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    throw new Error('policy.json is not valid JSON.');
  }
  const parsed = parsePolicyDocument(j);

  const sigFile = opts.sigFile || policySigPath(p);
  const mustVerify =
    requireSigned ||
    requireIntegrity ||
    parsed.require_signed_policy === true ||
    parsed.require_integrity_manifest === true ||
    existsSync(sigFile);
  let verified = null;
  if (mustVerify) {
    verified = verifyPolicySignature(j, {
      policyFile: p,
      sigFile,
      expectedOwner: opts.expectedOwner,
      rootDir: opts.rootDir,
      requireIntegrityManifest: requireIntegrity || parsed.require_integrity_manifest === true,
      skipIntegrityCheck: opts.skipIntegrityCheck === true,
    });
  }

  return {
    ...parsed,
    signed: !!verified,
    sigVersion: verified ? verified.version : 0,
    policySigner: verified ? verified.signer : '',
    policyHash: verified ? verified.hash : policyCanonicalHash(j),
    manifestHash: verified ? verified.manifestHash || '' : '',
    integrityVerified: Boolean(verified && verified.integrityVerified),
    integrityFileCount: verified ? verified.fileCount || 0 : 0,
    path: p,
    missing: false,
  };
}

export function policyStatus(opts = {}) {
  const p = opts.policyFile || policyPath();
  const sigFile = opts.sigFile || policySigPath(p);
  const requireSignedPolicy = opts.requireSignedPolicy === true || process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY === '1';
  const requireIntegrityManifest =
    opts.requireIntegrityManifest === true || process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST === '1';
  const missing = !existsSync(p);
  const sigPresent = existsSync(sigFile);
  try {
    const pol = loadPolicy({ ...opts, policyFile: p, sigFile });
    return {
      path: p,
      sigPath: sigFile,
      version: pol.version,
      sigVersion: pol.sigVersion || 0,
      missing: pol.missing,
      sigPresent,
      requireSignedPolicy: requireSignedPolicy || pol.require_signed_policy,
      requireIntegrityManifest: requireIntegrityManifest || pol.require_integrity_manifest,
      valid: !pol.missing,
      signed: pol.signed,
      signer: pol.policySigner || '',
      hash: pol.policyHash || '',
      manifestHash: pol.manifestHash || '',
      integrityVerified: Boolean(pol.integrityVerified),
      integrityFileCount: pol.integrityFileCount || 0,
      error: '',
    };
  } catch (e) {
    return {
      path: p,
      sigPath: sigFile,
      version: 0,
      sigVersion: 0,
      missing,
      sigPresent,
      requireSignedPolicy,
      requireIntegrityManifest,
      valid: false,
      signed: false,
      signer: '',
      hash: '',
      manifestHash: '',
      integrityVerified: false,
      integrityFileCount: 0,
      error: (e && e.message) || String(e),
    };
  }
}

function dryPath() {
  return join(blacksmithHome(), 'dry-runs.json');
}

function loadDryDisk() {
  try {
    const j = JSON.parse(readFileSync(dryPath(), 'utf8'));
    const now = Date.now();
    const keep = {};
    for (const [h, v] of Object.entries(j && typeof j === 'object' ? j : {})) {
      const ts = typeof v === 'object' && v !== null ? Number(v.ts) : Number(v);
      if (h && ts && now - ts < 24 * 60 * 60 * 1000) {
        keep[h.toLowerCase()] = typeof v === 'object' && v !== null ? { ...v, ts } : { ts };
      }
    }
    return keep;
  } catch {
    return {};
  }
}

export function markDryRun(userOpHash, meta = {}) {
  const h = String(userOpHash).toLowerCase();
  const entry = {
    ts: Date.now(),
    ...(meta && meta.stateDiffHash ? { stateDiffHash: String(meta.stateDiffHash) } : {}),
    ...(meta && meta.intentHash ? { intentHash: String(meta.intentHash) } : {}),
  };
  drySeen.set(h, entry);
  try {
    const keep = loadDryDisk();
    keep[h] = entry;
    const keys = Object.keys(keep);
    if (keys.length > 64) {
      keys.sort((a, b) => Number(keep[a].ts || 0) - Number(keep[b].ts || 0));
      for (const k of keys.slice(0, keys.length - 64)) delete keep[k];
    }
    mkdirSync(dirname(dryPath()), { recursive: true });
    writeFileSync(dryPath(), JSON.stringify(keep) + '\n', { mode: 0o600 });
  } catch {
  }
}

export function getDryRunMeta(userOpHash) {
  const h = String(userOpHash).toLowerCase();
  if (drySeen.has(h)) return drySeen.get(h);
  const disk = loadDryDisk();
  return disk[h] || null;
}

export function sawDryRun(userOpHash) {
  return Boolean(getDryRunMeta(userOpHash));
}

function bi(v) {
  if (v == null || v === '') return 0n;
  return BigInt(v);
}

function evalArgConstraints(argsHex, constraints, label) {
  for (const c of constraints || []) {
    const start = c.offset * 2;
    if (start + 64 > argsHex.length) {
      return `policy: ${label} calldata too short for argument constraint at byte offset ${c.offset}.`;
    }
    const wordHex = argsHex.slice(start, start + 64);
    if (c.type === 'address' && wordHex.slice(0, 24) !== '0'.repeat(24)) {
      return `policy: ${label} argument at offset ${c.offset} has non-zero upper bits in address word.`;
    }
    const got = BigInt('0x' + wordHex);
    const toBig = (val) => (c.type === 'address' ? BigInt(val) : BigInt(val));
    if (c.op === 'in') {
      const ok = c.value.some((v) => got === toBig(v));
      if (!ok) return `policy: ${label} argument at offset ${c.offset} is not in allowed set.`;
      continue;
    }
    const want = toBig(c.value);
    if (c.op === 'eq' && got !== want) return `policy: ${label} argument at offset ${c.offset} must equal ${c.value}.`;
    if (c.op === 'neq' && got === want) return `policy: ${label} argument at offset ${c.offset} must not equal ${c.value}.`;
    if (c.op === 'gt' && !(got > want)) return `policy: ${label} argument at offset ${c.offset} must be > ${c.value}.`;
    if (c.op === 'lt' && !(got < want)) return `policy: ${label} argument at offset ${c.offset} must be < ${c.value}.`;
    if (c.op === 'gte' && !(got >= want)) return `policy: ${label} argument at offset ${c.offset} must be >= ${c.value}.`;
    if (c.op === 'lte' && !(got <= want)) return `policy: ${label} argument at offset ${c.offset} exceeds max ${c.value}.`;
  }
  return '';
}

function hasRecipientArgConstraint(rule, offset) {
  return Boolean(
    rule &&
      Array.isArray(rule.args) &&
      rule.args.some((a) => a.offset === offset && (a.op === 'eq' || a.op === 'in')),
  );
}

function buildAllowedSet(policy) {
  const allowed = new Set((policy.allow_recipients || []).map((a) => String(a).toLowerCase()));
  for (const tier of policy.recipient_tiers || []) {
    for (const a of tier.addresses || []) allowed.add(String(a).toLowerCase());
  }
  for (const c of Object.keys(policy.contracts || {})) allowed.add(c.toLowerCase());
  return allowed;
}

function addRecipientFlow(byRecipient, addr, { native = 0n, token = '', amount = 0n }) {
  const k = String(addr).toLowerCase();
  if (!byRecipient[k]) byRecipient[k] = { native: 0n, erc20: {} };
  if (native > 0n) byRecipient[k].native += native;
  if (token && amount > 0n) {
    const t = token.toLowerCase();
    byRecipient[k].erc20[t] = (byRecipient[k].erc20[t] || 0n) + amount;
  }
}

/**
 * Inspect all call legs (including recursive nested execute/executeBatch) and compute
 * structured asset movement + policy errors.
 */
function inspectUserOp(op, policy, opts = {}) {
  const sender = String(op.sender || '').toLowerCase();
  if (!isAddress(sender)) return { error: 'policy: UserOp sender is missing.' };

  let decoded;
  try {
    decoded = decodeCallData(op.callData);
  } catch (e) {
    return { error: `policy: malformed callData — ${(e && e.message) || e}` };
  }
  if (decoded.kind !== 'execute' && decoded.kind !== 'executeBatch') {
    return { error: `policy: callData ${decoded.selector || '0x'} is not execute or executeBatch.` };
  }
  if (decoded.kind === 'execute' && decoded.operation !== 0) {
    return { error: 'policy: execute operation must be 0. Delegatecall is refused.' };
  }
  const calls = decoded.calls || [];
  if (!calls.length) return { error: 'policy: the UserOp has no calls.' };

  const allowedSet = buildAllowedSet(policy);
  const contracts = policy.contracts || {};
  const enable = isEnableOp(op);

  let native = 0n;
  const ercTotals = new Map();
  const spent = [];
  const allow = [];
  const byRecipient = {};
  const matchedSelectors = [];

  function walkCalls(list, depth) {
    for (const c of list) {
      const val = BigInt(c.value || 0n);
      native += val;
      const to = String(c.to || '').toLowerCase();
      if (to === sender) return 'policy: a call to the Kernel itself is refused.';
      if (to === ECDSA_VALIDATOR.toLowerCase()) return 'policy: a call to the owner validator is refused.';

      const rawHex = String(c.data || '0x').replace(/^0x/i, '').toLowerCase();
      const sel = rawHex.slice(0, 8);

      // Session enable bare 4-byte selector call (runs before strict known-selector length checks).
      if (depth === 0 && enable && rawHex.length === 8 && val === 0n) {
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        continue;
      }

      let inner;
      try {
        inner = decodeKnownInnerCall(c.data, depth);
      } catch (e) {
        return `policy: malformed inner call to ${to} — ${(e && e.message) || e}`;
      }

      if (inner.kind === 'disable' && to === SESSION_KEY_VALIDATOR.toLowerCase()) {
        if (val !== 0n) return 'policy: session disable must send no ETH.';
        continue;
      }

      // Check v2 selector/argument rule tree if configured for (to, sel).
      const contractSpec = contracts[to];
      const selRule = contractSpec && contractSpec.selectors && sel ? contractSpec.selectors[sel] : null;
      if (selRule) {
        if (selRule.action === 'deny') {
          return `policy: call to ${to} selector 0x${sel} is denied by contracts rule.`;
        }
        if (selRule.max_value_wei != null && val > selRule.max_value_wei) {
          return `policy: call value ${val} wei to ${to} selector 0x${sel} exceeds max_value_wei ${selRule.max_value_wei}.`;
        }
        const argErr = evalArgConstraints(rawHex.slice(8), selRule.args, `${to}:0x${sel}`);
        if (argErr) return argErr;
        matchedSelectors.push({ to, selector: sel, action: selRule.action || 'allow' });
      }

      if (inner.kind === 'empty') {
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
        continue;
      }

      if (inner.kind === 'nested') {
        if (!selRule && !policy.allow_arbitrary_calls) {
          return `policy: nested ${inner.nested.kind} call (0x${sel}) requires allow_arbitrary_calls or an explicit contracts rule.`;
        }
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
        if (inner.nested.kind === 'execute' && inner.nested.operation !== 0) {
          return 'policy: nested execute operation must be 0. Delegatecall is refused.';
        }
        const nestedCalls = inner.nested.calls || [];
        if (!nestedCalls.length) return 'policy: nested executeBatch has no calls.';
        const nestedErr = walkCalls(nestedCalls, depth + 1);
        if (nestedErr) return nestedErr;
        continue;
      }

      if (inner.kind === 'transfer') {
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        const recipOk = allowedSet.has(inner.to) || hasRecipientArgConstraint(selRule, 0);
        if (!recipOk) return `policy: recipient ${inner.to} is not on the allowlist.`;
        if (policy.max_erc20[to] == null && !selRule) {
          return `policy: token ${to} has no max_erc20. Set a cap before transfer, approve, or increaseAllowance.`;
        }
        ercTotals.set(to, (ercTotals.get(to) || 0n) + inner.amount);
        spent.push([to, inner.amount]);
        addRecipientFlow(byRecipient, inner.to, { token: to, amount: inner.amount });
        if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
        continue;
      }

      if (inner.kind === 'approve' || inner.kind === 'increaseAllowance') {
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        const recipOk = allowedSet.has(inner.spender) || hasRecipientArgConstraint(selRule, 0);
        if (!recipOk) return `policy: recipient ${inner.spender} is not on the allowlist.`;
        if (policy.max_erc20[to] == null && !selRule) {
          return `policy: token ${to} has no max_erc20. Set a cap before transfer, approve, or increaseAllowance.`;
        }
        ercTotals.set(to, (ercTotals.get(to) || 0n) + inner.amount);
        allow.push([to, inner.spender, inner.amount, inner.kind === 'approve' ? 'set' : 'add']);
        addRecipientFlow(byRecipient, inner.spender, { token: to, amount: inner.amount });
        if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
        continue;
      }

      if (inner.kind === 'transferFrom') {
        if (!selRule && !policy.allow_arbitrary_calls) {
          return `policy: inner selector 0x${sel} is not transfer, approve, increaseAllowance, or withdrawTo. Set allow_arbitrary_calls or add a contracts rule.`;
        }
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        const recipOk = allowedSet.has(inner.to) || hasRecipientArgConstraint(selRule, 32);
        if (!recipOk) return `policy: recipient ${inner.to} is not on the allowlist.`;
        if (policy.max_erc20[to] == null && !selRule) {
          return `policy: token ${to} has no max_erc20. Set a cap before transferFrom.`;
        }
        ercTotals.set(to, (ercTotals.get(to) || 0n) + inner.amount);
        spent.push([to, inner.amount]);
        addRecipientFlow(byRecipient, inner.to, { token: to, amount: inner.amount });
        if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
        continue;
      }

      if (inner.kind === 'permit') {
        if (!selRule && !policy.allow_arbitrary_calls) {
          return `policy: inner selector 0x${sel} is not transfer, approve, increaseAllowance, or withdrawTo. Set allow_arbitrary_calls or add a contracts rule.`;
        }
        if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
        const recipOk = allowedSet.has(inner.spender) || hasRecipientArgConstraint(selRule, 32);
        if (!recipOk) return `policy: recipient ${inner.spender} is not on the allowlist.`;
        if (policy.max_erc20[to] == null && !selRule) {
          return `policy: token ${to} has no max_erc20. Set a cap before permit.`;
        }
        ercTotals.set(to, (ercTotals.get(to) || 0n) + inner.amount);
        allow.push([to, inner.spender, inner.amount, 'set']);
        addRecipientFlow(byRecipient, inner.spender, { token: to, amount: inner.amount });
        if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
        continue;
      }

      if (inner.kind === 'withdrawTo') {
        if (!allowedSet.has(inner.to)) return `policy: recipient ${inner.to} is not on the allowlist.`;
        native += inner.amount;
        addRecipientFlow(byRecipient, inner.to, { native: inner.amount });
        continue;
      }

      // Unknown / custom selector.
      if (!selRule && !policy.allow_arbitrary_calls) {
        return `policy: inner selector 0x${sel} is not transfer, approve, increaseAllowance, or withdrawTo. Set allow_arbitrary_calls to permit other calls to an allowlisted contract.`;
      }
      if (!allowedSet.has(to)) return `policy: recipient ${to} is not on the allowlist.`;
      if (val > 0n) addRecipientFlow(byRecipient, to, { native: val });
    }
    return '';
  }

  const walkErr = walkCalls(calls, 0);
  if (walkErr) return { error: walkErr };

  const prefund = requiredPrefund(
    bi(op.callGasLimit),
    bi(op.verificationGasLimit),
    bi(op.preVerificationGas),
    bi(op.maxFeePerGas),
  );
  const pmCheck = validatePaymasterPolicy(op, policy, {
    now: opts.now != null ? Number(opts.now) : Date.now(),
    prefund,
  });
  if (!pmCheck.ok) return { error: pmCheck.error };

  const relayerGasWei = opts.relayerGasWei != null ? bi(opts.relayerGasWei) : 0n;
  const gasWei = prefund + relayerGasWei;
  const paymasterGasWei = pmCheck.hasPaymaster ? prefund : 0n;
  const paymaster = pmCheck.hasPaymaster ? pmCheck.paymaster : '';
  if (!pmCheck.hasPaymaster) {
    native += prefund;
  }

  return {
    error: '',
    move: { native, prefund, gasWei, relayerGasWei, paymasterGasWei, paymaster, spent, allow, byRecipient },
    ercTotals,
    matchedSelectors,
  };
}

function checkPortfolioCap(move, baseAgg, pct, snapshot, label, failClosed) {
  if (!snapshot || typeof snapshot !== 'object') {
    return failClosed ? `policy: ${label} requires a balance snapshot (fail-closed).` : '';
  }
  const totalNative = (baseAgg ? baseAgg.native : 0n) + move.native;
  const totalTokens = new Map();
  if (baseAgg) {
    for (const [tok, amt] of Object.entries(baseAgg.spent || {})) {
      totalTokens.set(tok, amt);
    }
  }
  for (const [tok, amt] of move.spent) {
    totalTokens.set(tok, (totalTokens.get(tok) || 0n) + amt);
  }

  if (snapshot.usd && typeof snapshot.usd.totalUsd === 'number' && snapshot.usd.totalUsd > 0) {
    const totalUsd = snapshot.usd.totalUsd;
    let spendUsd = 0;
    if (totalNative > 0n) {
      const natBal = BigInt(snapshot.nativeWei || 0);
      if (natBal <= 0n || typeof snapshot.usd.nativeUsd !== 'number') {
        if (failClosed) return `policy: ${label} cannot price native ETH outflow (fail-closed).`;
      } else {
        spendUsd += (Number(totalNative) / Number(natBal)) * snapshot.usd.nativeUsd;
      }
    }
    for (const [tok, amt] of totalTokens) {
      if (amt <= 0n) continue;
      const tokBal = BigInt((snapshot.tokens && snapshot.tokens[tok]) || 0);
      const tokUsd = snapshot.usd.tokensUsd && snapshot.usd.tokensUsd[tok];
      if (tokBal <= 0n || typeof tokUsd !== 'number') {
        if (failClosed) return `policy: ${label} cannot price token ${tok} outflow (fail-closed).`;
      } else {
        spendUsd += (Number(amt) / Number(tokBal)) * tokUsd;
      }
    }
    const usedPct = (spendUsd / totalUsd) * 100;
    if (usedPct > pct) {
      return `policy: ${label} USD outflow (${usedPct.toFixed(2)}%) exceeds ${pct}% portfolio cap.`;
    }
    return '';
  }

  // Exact integer basis-point ratio check per asset when USD marks are not provided.
  const bps = BigInt(Math.round(pct * 100));
  if (totalNative > 0n) {
    const natBal = snapshot.nativeWei != null ? BigInt(snapshot.nativeWei) : 0n;
    if (natBal <= 0n) {
      if (failClosed) return `policy: ${label} missing nativeWei balance in snapshot (fail-closed).`;
    } else if (totalNative * 10000n > natBal * bps) {
      return `policy: ${label} native outflow ${totalNative} wei exceeds ${pct}% of balance ${natBal} wei.`;
    }
  }
  for (const [tok, amt] of totalTokens) {
    if (amt <= 0n) continue;
    const tokBal = snapshot.tokens && snapshot.tokens[tok] != null ? BigInt(snapshot.tokens[tok]) : 0n;
    if (tokBal <= 0n) {
      if (failClosed) return `policy: ${label} missing token ${tok} balance in snapshot (fail-closed).`;
    } else if (amt * 10000n > tokBal * bps) {
      return `policy: ${label} token ${tok} outflow ${amt} exceeds ${pct}% of balance ${tokBal}.`;
    }
  }
  return '';
}

function checkRecipientTierPerOp(move, policy) {
  const tiers = policy.recipient_tiers || [];
  if (!tiers.length) return '';
  for (const [addr, flow] of Object.entries(move.byRecipient || {})) {
    for (const tier of tiers) {
      if (!tier.addresses.includes(addr)) continue;
      if (tier.action === 'deny') {
        return `policy: recipient ${addr} is denied by recipient tier "${tier.name}".`;
      }
      if (tier.max_native_per_op_wei != null && flow.native > tier.max_native_per_op_wei) {
        return `policy: native send ${flow.native} wei to ${addr} exceeds recipient tier "${tier.name}" per-op cap ${tier.max_native_per_op_wei}.`;
      }
      for (const [tok, amt] of Object.entries(flow.erc20 || {})) {
        if (tier.max_erc20_per_op[tok] != null && amt > tier.max_erc20_per_op[tok]) {
          return `policy: token ${tok} send ${amt} to ${addr} exceeds recipient tier "${tier.name}" per-op cap ${tier.max_erc20_per_op[tok]}.`;
        }
      }
    }
  }
  return '';
}

export function policyEvaluate(op, policy = loadPolicy(), opts = {}) {
  const deny = (reason) => ({ action: 'DENY', reason, triggers: [reason] });
  if (!policy || policy.missing) return deny('policy: no policy.json. Copy mcp/policy.example.json and set allow_recipients before signing.');
  let effective = policy;
  const ns = activeNamespace(opts.namespace);
  if (ns) {
    try {
      effective = resolveNamespacePolicy(policy, ns);
    } catch (e) {
      return deny((e && e.message) || String(e));
    }
  }
  const rawDelegation = opts.delegationChain || opts.delegation;
  let delegationResult = null;
  if (rawDelegation) {
    try {
      delegationResult = verifyDelegationChain(rawDelegation, {
        policy: effective,
        expectedOwner: opts.expectedOwner || effective.policySigner || '',
        now: opts.now != null ? Number(opts.now) : Date.now(),
        homeDir: opts.homeDir || blacksmithHome(),
        account: op && op.sender ? op.sender : '',
        chainId: opts.chainId != null ? Number(opts.chainId) : null,
        checkTombstones: opts.checkTombstones !== false,
      });
      effective = delegationResult.effectivePolicy;
    } catch (e) {
      return deny((e && e.message) || String(e));
    }
  }
  const allowedSet = buildAllowedSet(effective);
  if (!allowedSet.size) return deny('policy: allow_recipients is empty. Name every address this agent may pay.');
  if (effective.max_native_wei == null) {
    return deny('policy: set max_native_wei. It caps ETH out, EntryPoint withdrawTo, and the UserOp prefund.');
  }

  if (effective.gas_limits) {
    const gl = effective.gas_limits;
    const maxFee = bi(op.maxFeePerGas);
    const maxPrio = bi(op.maxPriorityFeePerGas);
    if (gl.max_fee_per_gas_wei != null && maxFee > gl.max_fee_per_gas_wei) {
      return deny(`policy: maxFeePerGas ${maxFee} exceeds gas_limits.max_fee_per_gas_wei ${gl.max_fee_per_gas_wei}.`);
    }
    if (gl.max_priority_fee_per_gas_wei != null && maxPrio > gl.max_priority_fee_per_gas_wei) {
      return deny(`policy: maxPriorityFeePerGas ${maxPrio} exceeds gas_limits.max_priority_fee_per_gas_wei ${gl.max_priority_fee_per_gas_wei}.`);
    }
    if (gl.max_priority_fee_gwei_wei != null && maxPrio > gl.max_priority_fee_gwei_wei) {
      return deny(`policy: maxPriorityFeePerGas ${maxPrio} wei exceeds gas_limits.max_priority_fee_gwei (${gl.max_priority_fee_gwei} gwei).`);
    }
    if (gl.max_base_fee_gwei_wei != null) {
      if (opts.baseFeePerGas != null && bi(opts.baseFeePerGas) > gl.max_base_fee_gwei_wei) {
        return deny(`policy: block baseFeePerGas ${bi(opts.baseFeePerGas)} wei exceeds gas_limits.max_base_fee_gwei (${gl.max_base_fee_gwei} gwei).`);
      }
      const impliedBase = maxFee > maxPrio ? maxFee - maxPrio : 0n;
      if (impliedBase > gl.max_base_fee_gwei_wei) {
        return deny(`policy: implied base fee ${impliedBase} wei exceeds gas_limits.max_base_fee_gwei (${gl.max_base_fee_gwei} gwei).`);
      }
    }
    if (gl.min_relayer_balance_wei != null && opts.relayerBalanceWei != null && bi(opts.relayerBalanceWei) < gl.min_relayer_balance_wei) {
      return deny(`policy: relayer balance ${bi(opts.relayerBalanceWei)} wei is below gas_limits.min_relayer_balance_wei ${gl.min_relayer_balance_wei}.`);
    }
  }

  const res = inspectUserOp(op, effective, opts);
  if (res.error) return deny(res.error);
  const { move, ercTotals, matchedSelectors } = res;

  if (effective.gas_limits) {
    const gl = effective.gas_limits;
    if (gl.max_prefund_wei != null && move.prefund > gl.max_prefund_wei) {
      return deny(`policy: UserOp prefund ${move.prefund} wei exceeds gas_limits.max_prefund_wei ${gl.max_prefund_wei}.`);
    }
    if (gl.max_gas_wei_per_op != null && move.gasWei > gl.max_gas_wei_per_op) {
      return deny(`policy: UserOp total gas ${move.gasWei} wei exceeds gas_limits.max_gas_wei_per_op ${gl.max_gas_wei_per_op}.`);
    }
    if (gl.max_relayer_wei_per_op != null && move.relayerGasWei > gl.max_relayer_wei_per_op) {
      return deny(`policy: outer relayer gas ${move.relayerGasWei} wei exceeds gas_limits.max_relayer_wei_per_op ${gl.max_relayer_wei_per_op}.`);
    }
    for (const [durKey, win] of Object.entries(gl.max_gas_wei_window || {})) {
      if (win.limit != null && move.gasWei > win.limit) {
        return deny(`policy: UserOp gas ${move.gasWei} wei exceeds ${durKey} gas_limits.max_gas_wei_window cap ${win.limit}.`);
      }
    }
    for (const [durKey, win] of Object.entries(gl.max_relayer_wei_window || {})) {
      if (win.limit != null && move.relayerGasWei > win.limit) {
        return deny(`policy: relayer gas ${move.relayerGasWei} wei exceeds ${durKey} gas_limits.max_relayer_wei_window cap ${win.limit}.`);
      }
    }
  }
  if (move.native > effective.max_native_wei) {
    return deny(`policy: native+deposit+prefund ${move.native} wei exceeds max_native_wei ${effective.max_native_wei}.`);
  }
  for (const [t, amt] of ercTotals) {
    if (effective.max_erc20[t] != null && amt > effective.max_erc20[t]) {
      return deny(`policy: token ${t} amount ${amt} exceeds max_erc20.`);
    }
  }

  for (const [durKey, win] of Object.entries(effective.windows || {})) {
    if (win.max_native_wei != null && move.native > win.max_native_wei) {
      return deny(`policy: native+prefund ${move.native} wei exceeds ${durKey} window cap ${win.max_native_wei}.`);
    }
    if (win.max_prefund_wei != null && move.prefund > win.max_prefund_wei) {
      return deny(`policy: prefund ${move.prefund} wei exceeds ${durKey} window prefund cap ${win.max_prefund_wei}.`);
    }
    for (const [t, amt] of ercTotals) {
      if (win.max_erc20[t] != null && amt > win.max_erc20[t]) {
        return deny(`policy: token ${t} amount ${amt} exceeds ${durKey} window cap ${win.max_erc20[t]}.`);
      }
    }
  }

  const tierErr = checkRecipientTierPerOp(move, effective);
  if (tierErr) return deny(tierErr);

  if (effective.portfolio_caps && effective.portfolio_caps.max_pct_per_op != null) {
    const pErr = checkPortfolioCap(
      move,
      null,
      effective.portfolio_caps.max_pct_per_op,
      opts.balanceSnapshot,
      'portfolio_caps.max_pct_per_op',
      effective.portfolio_caps.fail_closed,
    );
    if (pErr) return deny(pErr);
  }

  const triggers = evaluateApprovalTriggers(move, ercTotals, matchedSelectors, effective);
  if (triggers.length) {
    return { action: 'APPROVE', reason: triggers.join('; '), triggers, move };
  }
  return { action: 'ALLOW', reason: '', triggers: [], move };
}

export function policyCheck(op, policy = loadPolicy(), opts = {}) {
  const t0 = Date.now();
  const ev = policyEvaluate(op, policy, opts);
  const durationMs = Date.now() - t0;
  const homeDir = opts.homeDir || blacksmithHome();
  if (ev.action === 'DENY') {
    if (!opts.skipTelemetry) {
      recordPolicyDecision(
        { decision: 'deny', reason: ev.reason, chainId: opts.chainId, stage: 'check', durationMs },
        { homeDir },
      );
    }
    return ev.reason;
  }
  if (ev.action === 'APPROVE' && !opts.approved) {
    const reason = `policy: requires human approval (${ev.reason}).`;
    if (!opts.skipTelemetry) {
      recordPolicyDecision(
        { decision: 'approve', reason, chainId: opts.chainId, stage: 'check', durationMs },
        { homeDir },
      );
    }
    return reason;
  }
  if (!opts.skipTelemetry) {
    recordPolicyDecision(
      { decision: 'allow', chainId: opts.chainId, stage: 'check', durationMs },
      { homeDir },
    );
  }
  return '';
}

export function sessionCovers(op, session) {
  if (!session) return 'no session key';
  const now = Math.floor(Date.now() / 1000);
  if (session.validAfter && now < Number(session.validAfter)) return 'session not yet valid';
  if (session.validUntil && Number(session.validUntil) < 0xfffffffffffe && now > Number(session.validUntil)) {
    return 'session expired';
  }
  let decoded;
  try {
    decoded = decodeCallData(op.callData);
  } catch (e) {
    return `session: malformed callData (${(e && e.message) || e})`;
  }
  if (session.unrestricted) {
    if (decoded.kind === 'execute' && decoded.operation !== 0) return 'session: execute operation must be 0';
    return '';
  }
  if (decoded.kind !== 'execute' && decoded.kind !== 'executeBatch') {
    return 'session: calldata is not execute or executeBatch';
  }
  if (decoded.kind === 'execute' && decoded.operation !== 0) return 'session: execute operation must be 0';
  const calls = decoded.calls || [];
  if (!calls.length) return 'session: no calls';

  if (Array.isArray(session.permissions) && session.permissions.length > 0) {
    const perms = sessionPermissions(session);
    for (const c of calls) {
      const ok = perms.some((p) => permissionMatchesCall(p, c));
      if (!ok) return `session: no compiled permission matches call to ${c.to}`;
    }
    return '';
  }

  const targets = (session.targets || []).map((t) => String(t).toLowerCase());
  const sels = (session.selectors || []).map((s) => String(s).replace(/^0x/i, '').toLowerCase().padEnd(8, '0').slice(0, 8));
  const maxVal = session.valueLimit == null ? null : BigInt(session.valueLimit);
  for (const c of calls) {
    if (targets.length && !targets.includes(String(c.to).toLowerCase())) return `session: target ${c.to} not allowed`;
    if (maxVal != null && BigInt(c.value || 0) > maxVal) return 'session: value exceeds limit';
    const raw = String(c.data || '0x').replace(/^0x/i, '');
    if (raw.length < 8) return 'session: a limited session cannot sign calldata shorter than 4 bytes';
    const sel = raw.slice(0, 8);
    if (sels.length && !sels.includes(sel)) return `session: selector 0x${sel} not allowed`;
  }
  return '';
}

function overLifetimeCap(book, move, policy) {
  const nextNative = book.native + move.native;
  if (nextNative > policy.max_native_wei) {
    return `policy: lifetime native+prefund ${nextNative} wei exceeds max_native_wei ${policy.max_native_wei}. spend.json holds the running total.`;
  }
  for (const [tok, amt] of move.spent) {
    if (policy.max_erc20[tok] == null) continue;
    const next = (book.spent[tok] || 0n) + amt;
    if (next > policy.max_erc20[tok]) return `policy: lifetime transfer of ${tok} would be ${next}, above max_erc20.`;
  }
  for (const [tok, spender, amt, kind] of move.allow) {
    if (policy.max_erc20[tok] == null) continue;
    const cur = (book.allow[tok] && book.allow[tok][spender]) || 0n;
    const next = kind === 'set' ? amt : cur + amt;
    if (next > policy.max_erc20[tok]) return `policy: allowance of ${tok} for ${spender} would be ${next}, above max_erc20.`;
  }
  return '';
}

function checkRollingWindows(activeEntries, move, policy, now) {
  for (const [durKey, win] of Object.entries(policy.windows || {})) {
    const agg = aggregateWindow(activeEntries, { now, windowMs: win.seconds * 1000 });
    if (win.max_native_wei != null && agg.native + move.native > win.max_native_wei) {
      return `policy: rolling ${durKey} native+prefund ${agg.native + move.native} wei exceeds window cap ${win.max_native_wei}.`;
    }
    if (win.max_prefund_wei != null && agg.prefund + move.prefund > win.max_prefund_wei) {
      return `policy: rolling ${durKey} prefund ${agg.prefund + move.prefund} wei exceeds window cap ${win.max_prefund_wei}.`;
    }
    for (const [tok, amt] of move.spent) {
      if (win.max_erc20[tok] != null && (agg.spent[tok] || 0n) + amt > win.max_erc20[tok]) {
        return `policy: rolling ${durKey} transfer of ${tok} would be ${(agg.spent[tok] || 0n) + amt}, above window cap ${win.max_erc20[tok]}.`;
      }
    }
    for (const [tok, spender, amt, kind] of move.allow) {
      if (win.max_erc20[tok] == null) continue;
      const cur = (agg.allow[tok] && agg.allow[tok][spender]) || 0n;
      const next = kind === 'set' ? amt : cur + amt;
      if (next > win.max_erc20[tok]) {
        return `policy: rolling ${durKey} allowance of ${tok} for ${spender} would be ${next}, above window cap ${win.max_erc20[tok]}.`;
      }
    }
  }
  return '';
}

function checkRecipientTierWindows(activeEntries, move, policy, now) {
  const tiers = policy.recipient_tiers || [];
  if (!tiers.length) return '';
  for (const [addr, flow] of Object.entries(move.byRecipient || {})) {
    for (const tier of tiers) {
      if (!tier.addresses.includes(addr)) continue;
      for (const [durKey, spec] of Object.entries(tier.max_native_window_wei || {})) {
        if (flow.native <= 0n) continue;
        const agg = aggregateWindow(activeEntries, { now, windowMs: spec.seconds * 1000 });
        const prev = (agg.byRecipient[addr] && agg.byRecipient[addr].native) || 0n;
        if (prev + flow.native > spec.limit) {
          return `policy: rolling ${durKey} native send ${prev + flow.native} wei to ${addr} exceeds recipient tier "${tier.name}" cap ${spec.limit}.`;
        }
      }
      for (const [durKey, spec] of Object.entries(tier.max_erc20_window || {})) {
        for (const [tok, amt] of Object.entries(flow.erc20 || {})) {
          if (spec.tokens[tok] == null) continue;
          const agg = aggregateWindow(activeEntries, { now, windowMs: spec.seconds * 1000 });
          const prev = (agg.byRecipient[addr] && agg.byRecipient[addr].erc20 && agg.byRecipient[addr].erc20[tok]) || 0n;
          if (prev + amt > spec.tokens[tok]) {
            return `policy: rolling ${durKey} token ${tok} send ${prev + amt} to ${addr} exceeds recipient tier "${tier.name}" cap ${spec.tokens[tok]}.`;
          }
        }
      }
    }
  }
  return '';
}

function checkRateBucket(activeEntries, bucket, { now, chainId, session, label }) {
  if (!bucket) return '';
  const filter = {
    now,
    chainId: chainId != null ? chainId : null,
    session: session || '',
  };
  if (bucket.max_ops_per_hour != null) {
    const agg = aggregateWindow(activeEntries, { ...filter, windowMs: 3600 * 1000 });
    if (agg.opCount >= bucket.max_ops_per_hour) {
      return `policy: rate limit exceeded (${label}: ${agg.opCount}/${bucket.max_ops_per_hour} ops in 1h).`;
    }
  }
  if (bucket.max_ops_per_day != null) {
    const agg = aggregateWindow(activeEntries, { ...filter, windowMs: 86400 * 1000 });
    if (agg.opCount >= bucket.max_ops_per_day) {
      return `policy: rate limit exceeded (${label}: ${agg.opCount}/${bucket.max_ops_per_day} ops in 24h).`;
    }
  }
  if (bucket.interval_seconds != null && bucket.max_ops != null) {
    const agg = aggregateWindow(activeEntries, { ...filter, windowMs: bucket.interval_seconds * 1000 });
    if (agg.opCount >= bucket.max_ops) {
      return `policy: rate limit exceeded (${label}: ${agg.opCount}/${bucket.max_ops} ops in ${bucket.interval_seconds}s).`;
    }
  }
  if (bucket.min_seconds_between_ops != null) {
    const agg = aggregateWindow(activeEntries, { ...filter, windowMs: bucket.min_seconds_between_ops * 1000 });
    if (agg.lastOpTs && now - agg.lastOpTs < bucket.min_seconds_between_ops * 1000) {
      return `policy: rate limit cooldown (${label}: wait at least ${bucket.min_seconds_between_ops}s between UserOps).`;
    }
  }
  return '';
}

function checkRateLimits(activeEntries, policy, { now, chainId, session }) {
  const rl = policy.rate_limits;
  if (!rl) return '';

  const globalErr = checkRateBucket(activeEntries, rl, { now, label: 'global' });
  if (globalErr) return globalErr;

  if (rl.per_chain && chainId != null) {
    const chainBucket = rl.per_chain[String(Number(chainId))];
    if (chainBucket) {
      const err = checkRateBucket(activeEntries, chainBucket, {
        now,
        chainId: Number(chainId),
        label: `chain ${chainId}`,
      });
      if (err) return err;
    }
  }

  if (rl.per_session && session) {
    const err = checkRateBucket(activeEntries, rl.per_session, {
      now,
      session,
      label: `session ${session}`,
    });
    if (err) return err;
  }

  for (const rule of rl.custom || []) {
    const err = checkRateBucket(activeEntries, rule, {
      now,
      chainId: rule.scope === 'chain' ? chainId : null,
      session: rule.scope === 'session' ? session : '',
      label: `${rule.scope} ${rule.interval_seconds}s`,
    });
    if (err) return err;
  }

  return '';
}

function checkRollingGasLimits(records, activeEntries, move, policy, now, op) {
  const gl = policy.gas_limits;
  if (gl) {
    for (const [durKey, win] of Object.entries(gl.max_gas_wei_window || {})) {
      if (win.limit == null) continue;
      const windowMs = win.seconds * 1000;
      const agg = aggregateWindow(activeEntries, { now, windowMs });
      const rev = aggregateRevertedGas(records, { now, windowMs });
      const next = agg.gasWei + rev.gasWei + move.gasWei;
      if (next > win.limit) {
        return `policy: rolling ${durKey} cumulative gas ${next} wei exceeds gas_limits.max_gas_wei_window cap ${win.limit}.`;
      }
    }
    for (const [durKey, win] of Object.entries(gl.max_relayer_wei_window || {})) {
      if (win.limit == null) continue;
      const windowMs = win.seconds * 1000;
      const agg = aggregateWindow(activeEntries, { now, windowMs });
      const rev = aggregateRevertedGas(records, { now, windowMs });
      const next = agg.relayerGasWei + rev.relayerGasWei + move.relayerGasWei;
      if (next > win.limit) {
        return `policy: rolling ${durKey} relayer gas ${next} wei exceeds gas_limits.max_relayer_wei_window cap ${win.limit}.`;
      }
    }
    if (gl.max_reverted_gas_wei_per_hour != null) {
      const rev1h = aggregateRevertedGas(records, { now, windowMs: 3600 * 1000 });
      if (rev1h.gasWei >= gl.max_reverted_gas_wei_per_hour) {
        return `policy: 1h reverted gas waste ${rev1h.gasWei} wei reached gas_limits.max_reverted_gas_wei_per_hour ${gl.max_reverted_gas_wei_per_hour}.`;
      }
    }
  }
  if (move.paymaster && move.paymasterGasWei > 0n) {
    const pm = validatePaymasterPolicy(op, policy, { now, prefund: move.prefund, activeEntries });
    if (!pm.ok) return pm.error;
  }
  return '';
}

function checkLedgerAgainstPolicy(dir, move, pol, { op, now, chainId, session, excludeOpHash, balanceSnapshot, includeLegacy }) {
  const records = readLedgerRecords(dir);
  const legacy = includeLegacy ? readLegacySpend(dir) : null;
  const { committed, active } = resolveActiveEntries(records, { now, excludeOpHash });

  if (committed.has(excludeOpHash) || (legacy && legacy.ops && legacy.ops[excludeOpHash])) {
    return { alreadyCommitted: true, committed, legacy, error: '' };
  }

  const lifetimeBook = buildLifetimeBook(active, legacy);
  const deniedLifetime = overLifetimeCap(lifetimeBook, move, pol);
  if (deniedLifetime) return { alreadyCommitted: false, committed, legacy, error: deniedLifetime };

  const deniedWindow = checkRollingWindows(active, move, pol, now);
  if (deniedWindow) return { alreadyCommitted: false, committed, legacy, error: deniedWindow };

  const deniedGas = checkRollingGasLimits(records, active, move, pol, now, op);
  if (deniedGas) return { alreadyCommitted: false, committed, legacy, error: deniedGas };

  const deniedTierWin = checkRecipientTierWindows(active, move, pol, now);
  if (deniedTierWin) return { alreadyCommitted: false, committed, legacy, error: deniedTierWin };

  const deniedRate = checkRateLimits(active, pol, { now, chainId, session });
  if (deniedRate) return { alreadyCommitted: false, committed, legacy, error: deniedRate };

  if (pol.portfolio_caps && pol.portfolio_caps.max_pct_window) {
    for (const [durKey, spec] of Object.entries(pol.portfolio_caps.max_pct_window)) {
      const agg = aggregateWindow(active, { now, windowMs: spec.seconds * 1000 });
      const pErr = checkPortfolioCap(
        move,
        agg,
        spec.pct,
        balanceSnapshot,
        `portfolio_caps.max_pct_window.${durKey}`,
        pol.portfolio_caps.fail_closed,
      );
      if (pErr) return { alreadyCommitted: false, committed, legacy, error: pErr };
    }
  }

  return { alreadyCommitted: false, committed, legacy, error: '' };
}

/**
 * Atomic, file-locked spend reservation and commit against spend.jsonl (+ spend.json snapshot).
 * Both commit=false (holds) and commit=true (commits) are serialized across processes via spend.lock.
 * When a multi-agent namespace is active, both the isolated namespace ledger and the parent treasury
 * ledger are checked atomically before appending.
 */
export function reserveSpend(op, userOpHash, policy = loadPolicy(), commit = false, opts = {}) {
  const denied = policyCheck(op, policy, opts);
  if (denied) return denied;
  const h = String(userOpHash || '').toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(h)) return 'policy: userOpHash is missing.';

  const ns = activeNamespace(opts.namespace);
  let effectivePolicy = policy;
  if (ns) {
    try {
      effectivePolicy = resolveNamespacePolicy(policy, ns);
    } catch (e) {
      return (e && e.message) || String(e);
    }
  }

  const homeDir = opts.homeDir || blacksmithHome();
  const now = opts.now != null ? Number(opts.now) : Date.now();
  const chainId = opts.chainId != null ? Number(opts.chainId) : null;
  const session = opts.session ? String(opts.session).toLowerCase() : '';

  const rawDelegation = opts.delegationChain || opts.delegation;
  const delegationHops = [];
  if (rawDelegation) {
    let verified;
    try {
      verified = verifyDelegationChain(rawDelegation, {
        policy: effectivePolicy,
        expectedOwner: opts.expectedOwner || effectivePolicy.policySigner || '',
        now,
        homeDir,
        account: op && op.sender ? op.sender : '',
        chainId,
        checkTombstones: opts.checkTombstones !== false,
      });
    } catch (e) {
      return (e && e.message) || String(e);
    }
    // Build per-hop attenuated policies so every ancestor sub-budget is enforced atomically.
    let hopPol = effectivePolicy;
    for (const tok of verified.chain) {
      hopPol = attenuatePolicy(hopPol, tok.caveats || {});
      delegationHops.push({
        id: tok.id,
        hash: tok.token_hash,
        dir: join(homeDir, 'delegations', tok.token_hash.replace(/^0x/i, '').slice(0, 16)),
        policy: hopPol,
      });
    }
    effectivePolicy = verified.effectivePolicy;
  }

  const inspected = inspectUserOp(op, effectivePolicy, opts);
  if (inspected.error) return inspected.error;
  const move = inspected.move;

  return withSpendLock(homeDir, () => {
    const globalCheck = checkLedgerAgainstPolicy(homeDir, move, policy, {
      op,
      now,
      chainId,
      session,
      excludeOpHash: h,
      balanceSnapshot: opts.balanceSnapshot,
      includeLegacy: true,
    });
    if (globalCheck.alreadyCommitted) return '';
    if (globalCheck.error) return globalCheck.error;

    const gbCheck = checkGlobalBudget({
      homeDir,
      move,
      policy,
      chainId,
      opHash: h,
      now,
      prices: opts.prices || null,
    });
    if (!gbCheck.ok) {
      if (!opts.skipTelemetry) {
        recordPolicyDecision(
          { decision: 'deny', reason: gbCheck.error, chainId, opHash: h, stage: 'global_budget' },
          { homeDir },
        );
      }
      return gbCheck.error;
    }

    let nsDir = '';
    if (ns) {
      nsDir = namespaceDir(homeDir, ns);
      const nsCheck = checkLedgerAgainstPolicy(nsDir, move, effectivePolicy, {
        op,
        now,
        chainId,
        session,
        excludeOpHash: h,
        balanceSnapshot: opts.balanceSnapshot,
        includeLegacy: false,
      });
      if (nsCheck.error) return `namespace "${ns}": ${nsCheck.error}`;
    }

    for (const hop of delegationHops) {
      const hopCheck = checkLedgerAgainstPolicy(hop.dir, move, hop.policy, {
        op,
        now,
        chainId,
        session,
        excludeOpHash: h,
        balanceSnapshot: opts.balanceSnapshot,
        includeLegacy: false,
      });
      if (hopCheck.error) return `delegation "${hop.id}": ${hopCheck.error}`;
    }

    const record = {
      type: commit ? 'commit' : 'hold',
      opHash: h,
      ts: now,
      chainId,
      session,
      ...(ns ? { namespace: ns } : {}),
      ...(delegationHops.length ? { delegation: delegationHops[delegationHops.length - 1].id } : {}),
      ...serializeMove(
        gbCheck && gbCheck.valuation
          ? { ...move, ethWei: gbCheck.valuation.ethWei, usdCents: gbCheck.valuation.usdCents }
          : move,
      ),
    };
    appendLedgerRecord(homeDir, record);
    if (gbCheck && !gbCheck.skipped && gbCheck.valuation) {
      recordGlobalBudgetEntry({
        homeDir,
        type: commit ? 'commit' : 'hold',
        opHash: h,
        chainId,
        valuation: gbCheck.valuation,
        ts: now,
        session,
        namespace: ns || '',
      });
    }
    if (ns && nsDir) {
      appendLedgerRecord(nsDir, record);
    }
    for (const hop of delegationHops) {
      appendLedgerRecord(hop.dir, record);
    }

    if (commit) {
      // Update backwards-compatible spend.json snapshot from committed entries + legacy floor.
      const committedOnly = [...globalCheck.committed.values(), record];
      const nextBook = buildLifetimeBook(committedOnly, globalCheck.legacy);
      writeLegacySpend(homeDir, nextBook);
      if (!opts.skipTelemetry) {
        recordGasSpent(
          { gasWei: move.gasWei, relayerGasWei: move.relayerGasWei, chainId, opHash: h },
          { homeDir },
        );
      }
    }

    return '';
  });
}

const PQ_OP_NAMES = {
  1: 'PAY',
  2: 'VOID',
  3: 'ROTATE',
  4: 'START_RECOVERY',
  5: 'CANCEL_RECOVERY',
};

/**
 * Opt-in policy check for delivering an already user-signed PQ vault envelope.
 * Never authorizes PQ signing (MCP is strictly non-custodial for PQ keys).
 */
export function pqDeliveryPolicyCheck(envelope, outerGasCostWei, policy = loadPolicy()) {
  if (!policy || policy.missing) {
    return 'policy: no policy.json. Add an opt-in pq_delivery block before live PQ envelope delivery.';
  }
  const pq = policy.pq_delivery;
  if (!pq || !pq.enabled) {
    return 'policy: pq_delivery is disabled. Set pq_delivery.enabled = true in policy.json to opt in to live delivery.';
  }
  const decoded = envelope && envelope.decoded;
  if (!decoded) return 'policy: signed envelope is missing decoded operation.';
  const vault = String(decoded.vault || '').toLowerCase();
  if (!pq.allow_vaults.length || !pq.allow_vaults.includes(vault)) {
    return `policy: PQ vault ${vault} is not in pq_delivery.allow_vaults.`;
  }
  const opName = PQ_OP_NAMES[decoded.opKind] || String(decoded.opKind);
  if (!pq.allow_ops.includes(opName)) {
    return `policy: PQ operation ${opName} is not permitted by pq_delivery.allow_ops.`;
  }
  if (decoded.opKind === 1) {
    if (!pq.allow_recipients.length) {
      return 'policy: pq_delivery.allow_recipients is empty. Name every recipient this agent may deliver PAY envelopes to.';
    }
    for (const leg of decoded.legs || []) {
      const r = String(leg.recipient || '').toLowerCase();
      if (!pq.allow_recipients.includes(r)) {
        return `policy: PAY recipient ${r} is not in pq_delivery.allow_recipients.`;
      }
    }
  }
  if (pq.max_outer_gas_wei == null) {
    return 'policy: set pq_delivery.max_outer_gas_wei to cap outer transaction gas cost.';
  }
  const gasWei = BigInt(outerGasCostWei);
  if (gasWei > pq.max_outer_gas_wei) {
    return `policy: outer tx max gas cost ${gasWei} wei exceeds pq_delivery.max_outer_gas_wei ${pq.max_outer_gas_wei}.`;
  }
  return '';
}
