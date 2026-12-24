/**
 * On-chain Kernel v2 SessionKeyValidator inspection and revocation helpers
 * for onchain-ui (browser + Node). Zero dependencies.
 */
import {
  SESSION_KEY_VALIDATOR,
  encodeExecute,
  encodeSessionDisableKey,
  isAddress,
} from './kernel.mjs';

export const NONCES_SEL = '0x7ecebe00';
export const SESSION_DATA_SEL = '0x52721fdd';
export const DISABLE_SEL = '0x8fc925aa';
export const PERPETUAL_VALID_UNTIL = 0xfffffffffffe;
const ZERO_ROOT = '0x' + '00'.repeat(32);
const LS_SESS_PREFIX = 'v1w-sess-';

function padAddr(a) {
  return String(a || '').replace(/^0x/i, '').toLowerCase().padStart(64, '0');
}

export function encodeSessionNoncesCall(account) {
  if (!isAddress(account)) throw new Error('Invalid account address.');
  return NONCES_SEL + padAddr(account);
}

export function encodeSessionDataCall(sessionKey, account) {
  if (!isAddress(sessionKey)) throw new Error('Invalid session key address.');
  if (!isAddress(account)) throw new Error('Invalid account address.');
  return SESSION_DATA_SEL + padAddr(sessionKey) + padAddr(account);
}

export function decodeSessionNonces(rawHex) {
  if (typeof rawHex !== 'string' || !/^0x[0-9a-f]{128}$/i.test(rawHex)) {
    throw new Error('Invalid session nonces response.');
  }
  const clean = rawHex.slice(2);
  return {
    lastNonce: BigInt('0x' + clean.slice(0, 64)),
    invalidNonce: BigInt('0x' + clean.slice(64, 128)),
  };
}

export function decodeSessionData(rawHex) {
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

export function encodeSessionDisableCallData(sessionKey) {
  if (!isAddress(sessionKey)) throw new Error('Invalid session key address.');
  const body = String(encodeSessionDisableKey(sessionKey)).replace(/^0x/i, '').toLowerCase();
  const pad = (64 - (body.length % 64)) % 64;
  return (
    DISABLE_SEL +
    BigInt(32).toString(16).padStart(64, '0') +
    BigInt(body.length / 2).toString(16).padStart(64, '0') +
    body +
    '0'.repeat(pad)
  );
}

export function encodeSessionDisableUserOpCallData(sessionKey) {
  return encodeExecute(SESSION_KEY_VALIDATOR, 0n, encodeSessionDisableCallData(sessionKey));
}

export function classifySessionState(onchain, invalidNonce, nowSec = Math.floor(Date.now() / 1000)) {
  if (!onchain || onchain.validUntil <= 0) return 'inactive';
  if (BigInt(onchain.nonce) <= BigInt(invalidNonce)) return 'revoked';
  if (onchain.validUntil < PERPETUAL_VALID_UNTIL && nowSec > onchain.validUntil) return 'expired';
  if (nowSec < onchain.validAfter) return 'scheduled';
  return 'active';
}

export function formatSessionExpiry(validUntil) {
  const vu = Number(validUntil || 0);
  if (vu <= 0) return 'Not enabled';
  if (vu >= PERPETUAL_VALID_UNTIL) return 'No expiry';
  return new Date(vu * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

export async function readSessionStatus(account, sessionKey, callFn, nowSec = Math.floor(Date.now() / 1000)) {
  const aa = String(account || '').trim().toLowerCase();
  const sk = String(sessionKey || '').trim().toLowerCase();
  if (!isAddress(aa)) throw new Error('Enter a valid Kernel account address.');
  if (!isAddress(sk)) throw new Error('Enter a valid session key address (0x + 40 hex).');
  const [noncesHex, dataHex] = await Promise.all([
    callFn(SESSION_KEY_VALIDATOR, encodeSessionNoncesCall(aa)),
    callFn(SESSION_KEY_VALIDATOR, encodeSessionDataCall(sk, aa)),
  ]);
  const { lastNonce, invalidNonce } = decodeSessionNonces(noncesHex);
  const data = decodeSessionData(dataHex);
  const state = classifySessionState(data, invalidNonce, nowSec);
  return {
    session: sk,
    account: aa,
    state,
    canRevoke: state === 'active' || state === 'scheduled' || state === 'expired',
    unrestricted: data.merkleRoot === ZERO_ROOT && state !== 'inactive',
    merkleRoot: data.merkleRoot,
    validAfter: data.validAfter,
    validUntil: data.validUntil,
    expiryLabel: formatSessionExpiry(data.validUntil),
    nonce: data.nonce.toString(),
    lastNonce: lastNonce.toString(),
    invalidNonce: invalidNonce.toString(),
  };
}

function lsKey(chainId, aa) {
  return LS_SESS_PREFIX + String(chainId) + '-' + String(aa || '').toLowerCase();
}

export function loadTrackedSessions(chainId, aa) {
  if (!aa || typeof localStorage === 'undefined') return [];
  try {
    const raw = JSON.parse(localStorage.getItem(lsKey(chainId, aa)) || '[]');
    if (!Array.isArray(raw)) return [];
    return [...new Set(raw.map((a) => String(a || '').toLowerCase()).filter(isAddress))];
  } catch {
    return [];
  }
}

export function saveTrackedSessions(chainId, aa, addresses) {
  if (!aa || typeof localStorage === 'undefined') return;
  try {
    const clean = [...new Set((addresses || []).map((a) => String(a || '').toLowerCase()).filter(isAddress))];
    if (clean.length) localStorage.setItem(lsKey(chainId, aa), JSON.stringify(clean));
    else localStorage.removeItem(lsKey(chainId, aa));
  } catch {
  }
}
