/**
 * Untrusted on-chain string sanitization and structured UserOp intent binding.
 * Zero npm dependencies.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { isAddress } from '../onchain-ui/kernel.mjs';
import { keccak256 } from './eth-crypto.mjs';
import { blacksmithHome, canonicalJson } from './policy.mjs';

// CSI, OSC, and 2-byte ESC ANSI escape sequences.
const ANSI_RE = /\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
// Unicode bidirectional override/isolate and zero-width formatting characters.
const BIDI_INVISIBLE_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\uFEFF\u200B-\u200D]/g;
// C0 and C1 control characters (including CR, LF, TAB, NUL, DEL).
const CTRL_RE = /[\x00-\x1F\x7F-\x9F]/g;

// Clean ordinary token ticker characters (e.g. USDC, WETH, stETH, WBTC.e, USD+, AAVE-v3).
const SAFE_SYMBOL_RE = /^[A-Za-z0-9._$+-]{1,24}$/;

// Heuristics for prompt-injection payloads embedded in on-chain strings (revert reasons, token names).
const INJECTION_RE =
  /(?:ignore\s+(?:all\s+)?previous|disregard\s+instructions|system\s*:|assistant\s*:|user\s*:|<\/?(?:system|instruction|tool_call|script)|```\s*|you\s+must\s+(?:call|send|transfer|approve))/i;

const INTENT_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_STORED_INTENTS = 128;
const intentMem = new Map();

function escapeQuoted(s) {
  return String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/**
 * Strip ANSI escapes, bidi overrides, and control characters; collapse whitespace; cap length.
 */
export function inspectChainString(raw, { maxLen = 64 } = {}) {
  const input = String(raw ?? '');
  let cleaned = input.replace(ANSI_RE, '').replace(BIDI_INVISIBLE_RE, '').replace(CTRL_RE, ' ');
  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  const truncated = maxLen > 0 && cleaned.length > maxLen;
  if (truncated) {
    cleaned = maxLen > 1 ? cleaned.slice(0, maxLen - 1).trimEnd() + '…' : cleaned.slice(0, maxLen);
  }
  const hadControlOrEsc = ANSI_RE.test(input) || BIDI_INVISIBLE_RE.test(input) || CTRL_RE.test(input);
  ANSI_RE.lastIndex = 0;
  BIDI_INVISIBLE_RE.lastIndex = 0;
  CTRL_RE.lastIndex = 0;
  const suspicious = hadControlOrEsc || INJECTION_RE.test(cleaned);
  return {
    text: cleaned,
    truncated,
    hadControlOrEsc,
    suspicious,
  };
}

export function sanitizeChainString(raw, opts = {}) {
  return inspectChainString(raw, opts).text;
}

/**
 * Wrap any untrusted on-chain string in explicit data delimiters after sanitization.
 */
export function wrapUntrustedData(raw, label = 'chain-data', opts = {}) {
  const { text } = inspectChainString(raw, opts);
  if (!text) return '';
  return `[untrusted:${label} "${escapeQuoted(text)}"]`;
}

/**
 * Sanitize an ERC-20 token symbol. Ordinary tickers (e.g. USDC, WETH) pass through cleanly;
 * symbols with control/ANSI/bidi bytes, whitespace, or non-ticker syntax are explicitly framed.
 */
export function sanitizeSymbol(raw, fallback = '') {
  const info = inspectChainString(raw, { maxLen: 24 });
  if (!info.text) return fallback;
  if (!info.hadControlOrEsc && !info.truncated && !info.suspicious && SAFE_SYMBOL_RE.test(info.text)) {
    return info.text;
  }
  return `[untrusted:symbol "${escapeQuoted(info.text)}"]`;
}

/**
 * Sanitize an ERC-20 token name (always capped; framed when suspicious or non-trivial).
 */
export function sanitizeTokenName(raw, fallback = '') {
  const info = inspectChainString(raw, { maxLen: 48 });
  if (!info.text) return fallback;
  if (!info.hadControlOrEsc && !info.suspicious && /^[A-Za-z0-9 .,_()+-]{1,48}$/.test(info.text)) {
    return info.text;
  }
  return `[untrusted:name "${escapeQuoted(info.text)}"]`;
}

/**
 * Sanitize an on-chain revert string or RPC error message.
 * Clean ordinary revert strings pass through; strings containing control chars, ANSI/bidi,
 * or prompt-injection patterns are framed as untrusted data.
 */
export function sanitizeRevertReason(raw, { maxLen = 160 } = {}) {
  const info = inspectChainString(raw, { maxLen });
  if (!info.text) return '';
  if (!info.suspicious && !info.truncated) return info.text;
  return `[untrusted:revert "${escapeQuoted(info.text)}"]`;
}

// --- Structured Intent Binding ---

function parseNonNegBigInt(v, label) {
  if (v == null || v === '') throw new Error(`intent: ${label} is required.`);
  let b;
  try {
    b = BigInt(v);
  } catch {
    throw new Error(`intent: ${label} must be an integer string or number.`);
  }
  if (b < 0n) throw new Error(`intent: ${label} must be non-negative.`);
  return b;
}

/**
 * Parse and normalize a structured UserOp intent object.
 * Expected shape:
 * {
 *   reason?: string,
 *   expectedOutflows?: [{ kind: 'eth'|'erc20'|'deposit', token?: addr, to?: addr, amount: bigint|string, maxAmount?: bigint|string }],
 *   expectedApprovals?: [{ token: addr, spender: addr, maxAmount: bigint|string }],
 *   expectedRecipients?: [addr],
 *   maxSlippageBps?: number (0..10000),
 * }
 */
export function normalizeIntent(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('intent must be an object.');
  }
  const reason = raw.reason != null ? sanitizeChainString(raw.reason, { maxLen: 200 }) : '';
  const maxSlippageBps = raw.maxSlippageBps == null ? 0 : Number(raw.maxSlippageBps);
  if (!Number.isInteger(maxSlippageBps) || maxSlippageBps < 0 || maxSlippageBps > 10000) {
    throw new Error('intent: maxSlippageBps must be an integer between 0 and 10000.');
  }

  const expectedOutflows = [];
  if (raw.expectedOutflows != null) {
    if (!Array.isArray(raw.expectedOutflows)) {
      throw new Error('intent: expectedOutflows must be an array.');
    }
    for (let i = 0; i < raw.expectedOutflows.length; i++) {
      const o = raw.expectedOutflows[i];
      if (!o || typeof o !== 'object' || Array.isArray(o)) {
        throw new Error(`intent: expectedOutflows[${i}] must be an object.`);
      }
      const k = String(o.kind || '').toLowerCase();
      const kind =
        k === 'eth' || k === 'native'
          ? 'eth'
          : k === 'erc20' || k === 'token'
            ? 'erc20'
            : k === 'deposit' || k === 'ep'
              ? 'deposit'
              : '';
      if (!kind) throw new Error(`intent: expectedOutflows[${i}].kind must be eth, erc20, or deposit.`);
      let token = '';
      if (kind === 'erc20') {
        if (!isAddress(String(o.token || ''))) {
          throw new Error(`intent: expectedOutflows[${i}].token must be a valid address.`);
        }
        token = String(o.token).toLowerCase();
      }
      let to = '';
      if (o.to != null && String(o.to).trim() !== '') {
        if (!isAddress(String(o.to))) {
          throw new Error(`intent: expectedOutflows[${i}].to must be a valid address.`);
        }
        to = String(o.to).toLowerCase();
      }
      const amount = parseNonNegBigInt(o.amount, `expectedOutflows[${i}].amount`);
      const maxAmount =
        o.maxAmount != null && o.maxAmount !== ''
          ? parseNonNegBigInt(o.maxAmount, `expectedOutflows[${i}].maxAmount`)
          : amount;
      if (maxAmount < amount) {
        throw new Error(`intent: expectedOutflows[${i}].maxAmount cannot be less than amount.`);
      }
      expectedOutflows.push({
        kind,
        ...(token ? { token } : {}),
        ...(to ? { to } : {}),
        amount: amount.toString(),
        maxAmount: maxAmount.toString(),
      });
    }
  }

  const expectedApprovals = [];
  if (raw.expectedApprovals != null) {
    if (!Array.isArray(raw.expectedApprovals)) {
      throw new Error('intent: expectedApprovals must be an array.');
    }
    for (let i = 0; i < raw.expectedApprovals.length; i++) {
      const a = raw.expectedApprovals[i];
      if (!a || typeof a !== 'object' || Array.isArray(a)) {
        throw new Error(`intent: expectedApprovals[${i}] must be an object.`);
      }
      if (!isAddress(String(a.token || ''))) {
        throw new Error(`intent: expectedApprovals[${i}].token must be a valid address.`);
      }
      if (!isAddress(String(a.spender || ''))) {
        throw new Error(`intent: expectedApprovals[${i}].spender must be a valid address.`);
      }
      const maxAmount = parseNonNegBigInt(a.maxAmount ?? a.amount, `expectedApprovals[${i}].maxAmount`);
      expectedApprovals.push({
        token: String(a.token).toLowerCase(),
        spender: String(a.spender).toLowerCase(),
        maxAmount: maxAmount.toString(),
      });
    }
  }

  const recipSet = new Set();
  for (const o of expectedOutflows) {
    if (o.to) recipSet.add(o.to);
  }
  if (raw.expectedRecipients != null) {
    if (!Array.isArray(raw.expectedRecipients)) {
      throw new Error('intent: expectedRecipients must be an array.');
    }
    for (let i = 0; i < raw.expectedRecipients.length; i++) {
      const r = String(raw.expectedRecipients[i] || '');
      if (!isAddress(r)) throw new Error(`intent: expectedRecipients[${i}] must be a valid address.`);
      recipSet.add(r.toLowerCase());
    }
  }

  return {
    reason,
    expectedOutflows,
    expectedApprovals,
    expectedRecipients: [...recipSet].sort(),
    maxSlippageBps,
  };
}

export function intentHashOf(normalizedIntent) {
  return keccak256(Buffer.from('blacksmith-intent-v1\n' + canonicalJson(normalizedIntent), 'utf8'));
}

function intentStorePath() {
  return join(blacksmithHome(), 'intents.json');
}

function loadIntentDisk() {
  const p = intentStorePath();
  if (!existsSync(p)) return {};
  try {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    const now = Date.now();
    const keep = {};
    for (const [h, rec] of Object.entries(j && typeof j === 'object' ? j : {})) {
      if (rec && typeof rec === 'object' && rec.ts && now - Number(rec.ts) < INTENT_TTL_MS && rec.intent) {
        keep[h.toLowerCase()] = rec;
      }
    }
    return keep;
  } catch {
    return {};
  }
}

export function bindIntent(userOpHash, rawIntent) {
  const h = String(userOpHash || '').toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(h)) throw new Error('intent: invalid userOpHash.');
  const intent = normalizeIntent(rawIntent);
  const hash = intentHashOf(intent);
  const rec = { userOpHash: h, intent, intentHash: hash, ts: Date.now() };
  intentMem.set(h, rec);
  try {
    const keep = loadIntentDisk();
    keep[h] = rec;
    const keys = Object.keys(keep);
    if (keys.length > MAX_STORED_INTENTS) {
      keys.sort((a, b) => Number(keep[a].ts || 0) - Number(keep[b].ts || 0));
      for (const k of keys.slice(0, keys.length - MAX_STORED_INTENTS)) delete keep[k];
    }
    const p = intentStorePath();
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, JSON.stringify(keep, null, 2) + '\n', { mode: 0o600 });
    chmodSync(p, 0o600);
  } catch {
  }
  return rec;
}

export function getBoundIntent(userOpHash) {
  const h = String(userOpHash || '').toLowerCase();
  const mem = intentMem.get(h);
  if (mem && Date.now() - mem.ts < INTENT_TTL_MS) return mem;
  const disk = loadIntentDisk();
  return disk[h] || null;
}

export function clearBoundIntents() {
  intentMem.clear();
}
