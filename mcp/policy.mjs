import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { ECDSA_VALIDATOR, SESSION_KEY_VALIDATOR, isAddress, isEnableOp, requiredPrefund } from '../onchain-ui/kernel.mjs';
import { keccak256 } from './eth-crypto.mjs';
import { castKeyAddress, castSign, castVerify } from './cast-sign.mjs';
import { decodeCallData } from './tools-decode.mjs';

const drySeen = new Set();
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
} = {}) {
  if (!existsSync(policyFile)) throw new Error(`policy: ${policyFile} does not exist.`);
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(policyFile, 'utf8'));
  } catch {
    throw new Error('policy.json is not valid JSON.');
  }
  const hash = policyCanonicalHash(parsed);
  const signer = castKeyAddress(keystoreFile, passwordFile).toLowerCase();
  const signature = castSign(keystoreFile, passwordFile, hash, { personal: true });
  const doc = {
    version: 1,
    signer,
    hash,
    signature,
  };
  mkdirSync(dirname(sigFile), { recursive: true });
  writeFileSync(sigFile, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
  chmodSync(sigFile, 0o600);
  return { sigPath: sigFile, signer, hash };
}

export function verifyPolicySignature(parsed, { policyFile = policyPath(), sigFile = policySigPath(policyFile), expectedOwner } = {}) {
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
  let signature = '';
  let declaredHash = '';
  let declaredSigner = '';
  if (raw.startsWith('{')) {
    let doc;
    try {
      doc = JSON.parse(raw);
    } catch {
      throw new Error('policy: policy.json.sig is not valid JSON.');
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
  if (!castVerify(owner, hash, signature, { personal: true })) {
    throw new Error('policy: policy.json.sig signature verification failed — policy.json may have been tampered with.');
  }
  return { signer: owner, hash, sigPath: sigFile };
}

export function loadPolicy(opts = {}) {
  const p = opts.policyFile || policyPath();
  const requireSigned = opts.requireSignedPolicy === true || process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY === '1';
  if (!existsSync(p)) {
    if (requireSigned) {
      throw new Error('policy: no policy.json. Create and sign policy.json with the owner key before running signerd.');
    }
    return {
      max_native_wei: null,
      max_erc20: {},
      allow_recipients: [],
      require_dry_run_first: true,
      allow_arbitrary_calls: false,
      allow_unrestricted_session: false,
      require_signed_policy: false,
      signed: false,
      path: p,
      missing: true,
    };
  }
  let j;
  try {
    j = JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    throw new Error('policy.json is not valid JSON.');
  }
  const sigFile = opts.sigFile || policySigPath(p);
  const mustVerify = requireSigned || j.require_signed_policy === true || existsSync(sigFile);
  let verified = null;
  if (mustVerify) {
    verified = verifyPolicySignature(j, {
      policyFile: p,
      sigFile,
      expectedOwner: opts.expectedOwner,
    });
  }
  const allow = Array.isArray(j.allow_recipients) ? j.allow_recipients.map((a) => String(a).toLowerCase()).filter(isAddress) : [];
  const maxErc = {};
  if (j.max_erc20 && typeof j.max_erc20 === 'object') {
    for (const [k, v] of Object.entries(j.max_erc20)) {
      if (isAddress(k)) maxErc[k.toLowerCase()] = BigInt(v);
    }
  }
  return {
    max_native_wei: j.max_native_wei == null || j.max_native_wei === '' ? null : BigInt(j.max_native_wei),
    max_erc20: maxErc,
    allow_recipients: allow,
    require_dry_run_first: j.require_dry_run_first !== false,
    allow_arbitrary_calls: j.allow_arbitrary_calls === true,
    allow_unrestricted_session: j.allow_unrestricted_session === true,
    require_signed_policy: j.require_signed_policy === true,
    signed: !!verified,
    policySigner: verified ? verified.signer : '',
    policyHash: verified ? verified.hash : policyCanonicalHash(j),
    path: p,
    missing: false,
  };
}

export function policyStatus(opts = {}) {
  const p = opts.policyFile || policyPath();
  const sigFile = opts.sigFile || policySigPath(p);
  const requireSignedPolicy = opts.requireSignedPolicy === true || process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY === '1';
  const missing = !existsSync(p);
  const sigPresent = existsSync(sigFile);
  try {
    const pol = loadPolicy({ ...opts, policyFile: p, sigFile });
    return {
      path: p,
      sigPath: sigFile,
      missing: pol.missing,
      sigPresent,
      requireSignedPolicy: requireSignedPolicy || pol.require_signed_policy,
      valid: !pol.missing,
      signed: pol.signed,
      signer: pol.policySigner || '',
      hash: pol.policyHash || '',
      error: '',
    };
  } catch (e) {
    return {
      path: p,
      sigPath: sigFile,
      missing,
      sigPresent,
      requireSignedPolicy,
      valid: false,
      signed: false,
      signer: '',
      hash: '',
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
    for (const [h, t] of Object.entries(j && typeof j === 'object' ? j : {})) {
      const ts = Number(t);
      if (h && ts && now - ts < 24 * 60 * 60 * 1000) keep[h.toLowerCase()] = ts;
    }
    return keep;
  } catch {
    return {};
  }
}

export function markDryRun(userOpHash) {
  const h = String(userOpHash).toLowerCase();
  drySeen.add(h);
  try {
    const keep = loadDryDisk();
    keep[h] = Date.now();
    const keys = Object.keys(keep);
    if (keys.length > 64) {
      keys.sort((a, b) => keep[a] - keep[b]);
      for (const k of keys.slice(0, keys.length - 64)) delete keep[k];
    }
    mkdirSync(dirname(dryPath()), { recursive: true });
    writeFileSync(dryPath(), JSON.stringify(keep) + '\n', { mode: 0o600 });
  } catch {
  }
}

export function sawDryRun(userOpHash) {
  const h = String(userOpHash).toLowerCase();
  if (drySeen.has(h)) return true;
  return h in loadDryDisk();
}

const TRANSFER_SEL = 'a9059cbb';
const APPROVE_SEL = '095ea7b3';
const INCREASE_SEL = '39509351';
const WITHDRAW_SEL = '205c2878';
const DISABLE_SEL = '8fc925aa';

function wordAmt(h, at) {
  return BigInt('0x' + h.slice(at, at + 64));
}

function innerRecipients(call) {
  const h = String(call.data || '0x').replace(/^0x/i, '');
  const sel = h.slice(0, 8);
  if ((sel === TRANSFER_SEL || sel === APPROVE_SEL || sel === INCREASE_SEL) && h.length >= 136) {
    return ['0x' + h.slice(32, 72), call.to];
  }
  if (sel === WITHDRAW_SEL && h.length >= 136) return ['0x' + h.slice(32, 72)];
  return [call.to];
}

function bi(v) {
  if (v == null || v === '') return 0n;
  return BigInt(v);
}

export function policyCheck(op, policy = loadPolicy()) {
  if (!policy || policy.missing) return 'policy: no policy.json. Copy mcp/policy.example.json and set allow_recipients before signing.';
  if (!policy.allow_recipients.length) return 'policy: allow_recipients is empty. Name every address this agent may pay.';
  if (policy.max_native_wei == null) {
    return 'policy: set max_native_wei. It caps ETH out, EntryPoint withdrawTo, and the UserOp prefund.';
  }
  const sender = String(op.sender || '').toLowerCase();
  if (!isAddress(sender)) return 'policy: UserOp sender is missing.';
  const decoded = decodeCallData(op.callData);
  if (decoded.kind !== 'execute' && decoded.kind !== 'executeBatch') {
    return `policy: callData ${decoded.selector || '0x'} is not execute or executeBatch.`;
  }
  if (decoded.kind === 'execute' && decoded.operation !== 0) {
    return 'policy: execute operation must be 0. Delegatecall is refused.';
  }
  const calls = decoded.calls || [];
  if (!calls.length) return 'policy: the UserOp has no calls.';
  const recips = new Set();
  const enable = isEnableOp(op);
  let native = 0n;
  const erc = new Map();
  for (const c of calls) {
    native += BigInt(c.value || 0n);
    const to = String(c.to || '').toLowerCase();
    if (to === sender) return 'policy: a call to the Kernel itself is refused.';
    if (to === ECDSA_VALIDATOR.toLowerCase()) return 'policy: a call to the owner validator is refused.';
    const h = String(c.data || '').replace(/^0x/i, '');
    const sel = h.slice(0, 8);
    if (sel === DISABLE_SEL && to === SESSION_KEY_VALIDATOR.toLowerCase()) {
      if (BigInt(c.value || 0n) !== 0n) return 'policy: session disable must send no ETH.';
      continue;
    }
    if (enable && h.length === 8 && BigInt(c.value || 0n) === 0n) {
      if (!policy.allow_recipients.includes(to)) return `policy: recipient ${to} is not on the allowlist.`;
      continue;
    }
    if (
      sel &&
      sel !== TRANSFER_SEL &&
      sel !== APPROVE_SEL &&
      sel !== INCREASE_SEL &&
      sel !== WITHDRAW_SEL &&
      !policy.allow_arbitrary_calls
    ) {
      return `policy: inner selector 0x${sel} is not transfer, approve, increaseAllowance, or withdrawTo. Set allow_arbitrary_calls to permit other calls to an allowlisted contract.`;
    }
    for (const r of innerRecipients(c)) if (r) recips.add(String(r).toLowerCase());
    if ((sel === TRANSFER_SEL || sel === APPROVE_SEL || sel === INCREASE_SEL) && h.length >= 136) {
      const amt = wordAmt(h, 72);
      const tok = String(c.to).toLowerCase();
      if (policy.max_erc20[tok] == null) {
        return `policy: token ${tok} has no max_erc20. Set a cap before transfer, approve, or increaseAllowance.`;
      }
      erc.set(tok, (erc.get(tok) || 0n) + amt);
    }
    if (sel === WITHDRAW_SEL && h.length >= 136) native += wordAmt(h, 72);
  }
  for (const r of recips) {
    if (!policy.allow_recipients.includes(r)) return `policy: recipient ${r} is not on the allowlist.`;
  }
  native += requiredPrefund(bi(op.callGasLimit), bi(op.verificationGasLimit), bi(op.preVerificationGas), bi(op.maxFeePerGas));
  if (native > policy.max_native_wei) {
    return `policy: native+deposit+prefund ${native} wei exceeds max_native_wei ${policy.max_native_wei}.`;
  }
  for (const [t, amt] of erc) {
    if (policy.max_erc20[t] != null && amt > policy.max_erc20[t]) {
      return `policy: token ${t} amount ${amt} exceeds max_erc20.`;
    }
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
  if (session.unrestricted) {
    const decoded = decodeCallData(op.callData);
    if (decoded.kind === 'execute' && decoded.operation !== 0) return 'session: execute operation must be 0';
    return '';
  }
  const decoded = decodeCallData(op.callData);
  if (decoded.kind !== 'execute' && decoded.kind !== 'executeBatch') {
    return 'session: calldata is not execute or executeBatch';
  }
  if (decoded.kind === 'execute' && decoded.operation !== 0) return 'session: execute operation must be 0';
  const calls = decoded.calls || [];
  if (!calls.length) return 'session: no calls';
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

function spendPath() {
  return join(blacksmithHome(), 'spend.json');
}

function loadSpend() {
  try {
    const j = JSON.parse(readFileSync(spendPath(), 'utf8'));
    const spent = {};
    const allow = {};
    for (const [k, v] of Object.entries(j.spent || {})) spent[k] = BigInt(v);
    for (const [tok, sp] of Object.entries(j.allow || {})) {
      allow[tok] = {};
      for (const [s, v] of Object.entries(sp || {})) allow[tok][s] = BigInt(v);
    }
    return { native: BigInt(j.native || 0), spent, allow, ops: { ...(j.ops || {}) } };
  } catch {
    return { native: 0n, spent: {}, allow: {}, ops: {} };
  }
}

function saveSpend(book) {
  const spent = {};
  const allow = {};
  for (const [k, v] of Object.entries(book.spent)) spent[k] = v.toString();
  for (const [tok, sp] of Object.entries(book.allow)) {
    allow[tok] = {};
    for (const [s, v] of Object.entries(sp)) allow[tok][s] = v.toString();
  }
  const path = spendPath();
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify({ native: book.native.toString(), spent, allow, ops: book.ops }) + '\n', { mode: 0o600 });
  chmodSync(path, 0o600);
}

function movement(op) {
  const decoded = decodeCallData(op.callData);
  let native = 0n;
  const spent = [];
  const allow = [];
  for (const c of decoded.calls || []) {
    native += BigInt(c.value || 0n);
    const h = String(c.data || '').replace(/^0x/i, '');
    const sel = h.slice(0, 8);
    if (sel === TRANSFER_SEL && h.length >= 136) spent.push([String(c.to).toLowerCase(), wordAmt(h, 72)]);
    if ((sel === APPROVE_SEL || sel === INCREASE_SEL) && h.length >= 136) {
      allow.push([
        String(c.to).toLowerCase(),
        ('0x' + h.slice(32, 72)).toLowerCase(),
        wordAmt(h, 72),
        sel === APPROVE_SEL ? 'set' : 'add',
      ]);
    }
    if (sel === WITHDRAW_SEL && h.length >= 136) native += wordAmt(h, 72);
  }
  native += requiredPrefund(bi(op.callGasLimit), bi(op.verificationGasLimit), bi(op.preVerificationGas), bi(op.maxFeePerGas));
  return { native, spent, allow };
}

/** Signed-but-unsent moves per spend.json path. Only this process can broadcast them, since the signature never leaves it. */
const heldBy = new Map();

function openBook() {
  const key = spendPath();
  if (!heldBy.has(key)) heldBy.set(key, {});
  return { base: loadSpend(), held: heldBy.get(key) };
}

function applyMove(book, h, move) {
  if (book.ops[h]) return;
  book.native += move.native;
  for (const [tok, amt] of move.spent) book.spent[tok] = (book.spent[tok] || 0n) + amt;
  for (const [tok, spender, amt, kind] of move.allow) {
    if (!book.allow[tok]) book.allow[tok] = {};
    const cur = book.allow[tok][spender] || 0n;
    book.allow[tok][spender] = kind === 'set' ? amt : cur + amt;
  }
  book.ops[h] = true;
}

function viewSpend(row) {
  const book = {
    native: row.base.native,
    spent: { ...row.base.spent },
    allow: {},
    ops: { ...row.base.ops },
  };
  for (const [tok, sp] of Object.entries(row.base.allow)) book.allow[tok] = { ...sp };
  for (const [h, move] of Object.entries(row.held)) applyMove(book, h, move);
  return book;
}

function overCap(book, move, policy) {
  const nextNative = book.native + move.native;
  if (nextNative > policy.max_native_wei) {
    return `policy: lifetime native+prefund ${nextNative} wei exceeds max_native_wei ${policy.max_native_wei}. spend.json holds the running total.`;
  }
  for (const [tok, amt] of move.spent) {
    const next = (book.spent[tok] || 0n) + amt;
    if (next > policy.max_erc20[tok]) return `policy: lifetime transfer of ${tok} would be ${next}, above max_erc20.`;
  }
  for (const [tok, spender, amt, kind] of move.allow) {
    const cur = (book.allow[tok] && book.allow[tok][spender]) || 0n;
    const next = kind === 'set' ? amt : cur + amt;
    if (next > policy.max_erc20[tok]) return `policy: allowance of ${tok} for ${spender} would be ${next}, above max_erc20.`;
  }
  return '';
}

/** Lifetime ceiling, read fresh from spend.json on every call. Signing holds the amount in this process.
 * commit writes it to spend.json, and a live submit commits before broadcast: a failed broadcast still counts,
 * so a crash cannot lose a spend. The same userOpHash is counted once, so a retry does not spend the cap twice. */
export function reserveSpend(op, userOpHash, policy = loadPolicy(), commit = false) {
  const denied = policyCheck(op, policy);
  if (denied) return denied;
  const h = String(userOpHash || '').toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(h)) return 'policy: userOpHash is missing.';
  const row = openBook();
  const move = row.held[h] || movement(op);
  delete row.held[h];
  if (row.base.ops[h]) return '';
  const deniedCap = overCap(viewSpend(row), move, policy);
  if (deniedCap) return deniedCap;
  if (!commit) {
    row.held[h] = move;
    return '';
  }
  applyMove(row.base, h, move);
  saveSpend(row.base);
  return '';
}
