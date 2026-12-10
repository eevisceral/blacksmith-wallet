import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { ECDSA_VALIDATOR, SESSION_KEY_VALIDATOR, isAddress, isEnableOp, requiredPrefund } from '../onchain-ui/kernel.mjs';
import { decodeCallData } from './tools-decode.mjs';

const drySeen = new Set();

export function blacksmithHome() {
  return process.env.BLACKSMITH_HOME || join(homedir(), '.blacksmith');
}

export function policyPath() {
  return process.env.BLACKSMITH_POLICY || join(blacksmithHome(), 'policy.json');
}

export function loadPolicy() {
  const p = policyPath();
  const defaultPq = {
    enabled: false,
    allow_vaults: [],
    allow_recipients: [],
    allow_ops: [],
    max_outer_gas_wei: null,
    require_dry_run_first: true,
  };
  if (!existsSync(p)) {
    return {
      max_native_wei: null,
      max_erc20: {},
      allow_recipients: [],
      require_dry_run_first: true,
      allow_arbitrary_calls: false,
      allow_unrestricted_session: false,
      pq_delivery: defaultPq,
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
  const allow = Array.isArray(j.allow_recipients) ? j.allow_recipients.map((a) => String(a).toLowerCase()).filter(isAddress) : [];
  const maxErc = {};
  if (j.max_erc20 && typeof j.max_erc20 === 'object') {
    for (const [k, v] of Object.entries(j.max_erc20)) {
      if (isAddress(k)) maxErc[k.toLowerCase()] = BigInt(v);
    }
  }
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
  return {
    max_native_wei: j.max_native_wei == null || j.max_native_wei === '' ? null : BigInt(j.max_native_wei),
    max_erc20: maxErc,
    allow_recipients: allow,
    require_dry_run_first: j.require_dry_run_first !== false,
    allow_arbitrary_calls: j.allow_arbitrary_calls === true,
    allow_unrestricted_session: j.allow_unrestricted_session === true,
    pq_delivery,
    path: p,
    missing: false,
  };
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
