/**
 * EIP-7702 delegation status & authorization verification bridge (`mcp/bridges/eip7702.mjs`).
 * Extends Phase 2's EIP-7702 recipient policy gate with:
 * - Delegation designator inspection (`0xef0100` + 20-byte delegate)
 * - Exact EIP-7702 authorization tuple RLP encoding and `0x05 || rlp([chain_id, address, nonce])` hashing
 * - Authorization tuple verification (secp256k1 low-s bounds, nonce < 2^64, chainId, delegate allowlist, ECDSA verify)
 * Zero npm dependencies.
 */
import { ZERO_ADDR, isAddress } from '../../onchain-ui/kernel.mjs';
import { keccak256 } from '../eth-crypto.mjs';
import { castSign, castVerify } from '../cast-sign.mjs';
import { checkEip7702Recipients, parseEip7702Delegate } from '../simulate.mjs';

export const EIP7702_PREFIX = '0xef0100';
export const EIP7702_MAGIC = 0x05;

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = SECP256K1_N >> 1n;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_U256 = (1n << 256n) - 1n;

export { parseEip7702Delegate, checkEip7702Recipients };

function exactInteger(value) {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) {
    throw new Error('eip7702: use a string or bigint for integers outside the safe range.');
  }
  return BigInt(value);
}

function jsonInteger(value) {
  return BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER) ? BigInt(value).toString() : Number(value);
}

// --- Minimal exact RLP encoder for EIP-7702 [chain_id, address, nonce] ---

function bigIntToMinimalBytes(n) {
  const v = BigInt(n);
  if (v < 0n) throw new Error('eip7702: integer must be non-negative.');
  if (v === 0n) return Buffer.alloc(0);
  let hex = v.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex');
}

function rlpEncodeLength(len, offset) {
  if (len < 56) return Buffer.from([len + offset]);
  const lenBytes = bigIntToMinimalBytes(BigInt(len));
  return Buffer.concat([Buffer.from([offset + 55 + lenBytes.length]), lenBytes]);
}

function rlpEncodeBytes(buf) {
  if (buf.length === 1 && buf[0] < 0x80) return buf;
  return Buffer.concat([rlpEncodeLength(buf.length, 0x80), buf]);
}

function rlpEncodeList(items) {
  const payload = Buffer.concat(items);
  return Buffer.concat([rlpEncodeLength(payload.length, 0xc0), payload]);
}

/**
 * Inspect bytecode returned by `eth_getCode` for an EIP-7702 delegation designator.
 */
export function inspectDelegationCode(code) {
  const s = String(code || '0x').trim().toLowerCase();
  const clean = s.startsWith('0x') ? s : '0x' + s;
  const delegate = parseEip7702Delegate(clean);
  const byteLength = Math.max(0, (clean.length - 2) / 2);
  return {
    isDelegated: Boolean(delegate),
    delegate: delegate || null,
    isCleared: clean === '0x' || clean === '0x0' || byteLength === 0,
    codeSize: byteLength,
  };
}

/**
 * Query and evaluate an address's EIP-7702 delegation status against Policy Engine v2.
 */
export async function getDelegationStatus(address, { getCode, chainId = 1, policy = null } = {}) {
  const addr = String(address || '').trim();
  if (!isAddress(addr)) {
    throw new Error(`eip7702: invalid address "${address}".`);
  }
  if (typeof getCode !== 'function') {
    throw new Error('eip7702: getCode(address) function is required.');
  }
  const code = await getCode(addr.toLowerCase());
  const info = inspectDelegationCode(code);
  const allowDelegates = new Set(
    ((policy && policy.allow_eip7702_delegates) || []).map((a) => String(a).toLowerCase()),
  );
  const denyEnabled = Boolean(policy && policy.deny_eip7702_recipients);

  let policyAllowed = true;
  let policyReason = '';
  if (info.isDelegated && denyEnabled && !allowDelegates.has(info.delegate)) {
    policyAllowed = false;
    policyReason = `delegate ${info.delegate} is not in policy.allow_eip7702_delegates (deny_eip7702_recipients active).`;
  }

  return {
    address: addr.toLowerCase(),
    chainId: jsonInteger(chainId),
    ...info,
    policyAllowed,
    policyReason,
  };
}

/**
 * Encode EIP-7702 authorization payload: `0x05 || rlp([chain_id, address, nonce])`.
 */
export function encodeAuthorizationPayload({ chainId = 0, address, nonce = 0 } = {}) {
  const cid = exactInteger(chainId);
  if (cid < 0n || cid > MAX_U256) {
    throw new Error('eip7702: chainId must be a uint256.');
  }
  const addr = String(address || '').trim();
  if (!isAddress(addr)) {
    throw new Error(`eip7702: invalid delegate address "${address}".`);
  }
  const n = exactInteger(nonce);
  if (n < 0n || n > MAX_U64) {
    throw new Error('eip7702: nonce must be a uint64 (0 <= nonce < 2^64).');
  }
  const addrBytes = Buffer.from(addr.slice(2).toLowerCase(), 'hex');
  const rlp = rlpEncodeList([
    rlpEncodeBytes(bigIntToMinimalBytes(cid)),
    rlpEncodeBytes(addrBytes),
    rlpEncodeBytes(bigIntToMinimalBytes(n)),
  ]);
  return Buffer.concat([Buffer.from([EIP7702_MAGIC]), rlp]);
}

/**
 * Compute the canonical EIP-7702 authorization signing digest:
 * `keccak256(0x05 || rlp([chain_id, address, nonce]))`.
 */
export function authorizationHash({ chainId = 0, address, nonce = 0 } = {}) {
  const payload = encodeAuthorizationPayload({ chainId, address, nonce });
  return keccak256(payload);
}

function parseHexUint(v, label) {
  const s = String(v ?? '').trim();
  if (!s) throw new Error(`eip7702: ${label} is required.`);
  try {
    return BigInt(s);
  } catch {
    throw new Error(`eip7702: ${label} must be an integer or 0x-hex.`);
  }
}

function packSignature65(r, s, yParity) {
  const rHex = BigInt(r).toString(16).padStart(64, '0');
  const sHex = BigInt(s).toString(16).padStart(64, '0');
  const vHex = (Number(yParity) + 27).toString(16).padStart(2, '0');
  return '0x' + rHex + sHex + vHex;
}

/**
 * Sign an EIP-7702 authorization tuple with a keystore or custom signFn(hash32) -> 65-byte sig.
 */
export function signAuthorizationTuple({
  chainId = 0,
  address,
  nonce = 0,
  keystoreFile = '',
  passwordFile = '',
  signFn = null,
} = {}) {
  const hash = authorizationHash({ chainId, address, nonce });
  const sig =
    typeof signFn === 'function'
      ? signFn(hash)
      : castSign(keystoreFile, passwordFile, hash, { personal: false });
  const clean = String(sig || '').replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{130}$/.test(clean)) {
    throw new Error('eip7702: signer did not return a valid 65-byte ECDSA signature.');
  }
  const r = '0x' + clean.slice(0, 64);
  const s = '0x' + clean.slice(64, 128);
  const rawV = parseInt(clean.slice(128, 130), 16);
  const yParity = rawV >= 27 ? rawV - 27 : rawV;
  if (yParity !== 0 && yParity !== 1) {
    throw new Error(`eip7702: invalid recovery yParity (${rawV}).`);
  }
  return {
    chainId: jsonInteger(chainId),
    address: String(address).toLowerCase(),
    nonce: jsonInteger(nonce),
    yParity,
    r,
    s,
    hash,
  };
}

/**
 * Verify an EIP-7702 authorization tuple against spec bounds, chainId, delegate allowlist,
 * and ECDSA authority signature. Fail-closed on any violation.
 */
export function verifyAuthorizationTuple(
  auth,
  {
    expectedChainId = null,
    expectedAuthority = '',
    policy = null,
    requireAllowlistedDelegate = true,
    allowClearDelegation = true,
    verifyFn = null,
  } = {},
) {
  if (!auth || typeof auth !== 'object' || Array.isArray(auth)) {
    return { ok: false, error: 'eip7702: authorization tuple must be an object.' };
  }

  let hash;
  let cid;
  let nonce;
  let delegate;
  try {
    cid = exactInteger(auth.chainId ?? 0);
    nonce = exactInteger(auth.nonce ?? 0);
    delegate = String(auth.address || '').trim().toLowerCase();
    hash = authorizationHash({ chainId: cid, address: delegate, nonce });
  } catch (e) {
    return { ok: false, error: (e && e.message) || String(e) };
  }

  if (expectedChainId != null && cid !== 0n && cid !== BigInt(expectedChainId)) {
    return {
      ok: false,
      hash,
      delegate,
      chainId: jsonInteger(cid),
      error: `eip7702: authorization chainId ${cid} does not match expected chain ${expectedChainId}.`,
    };
  }

  const rawY = auth.yParity != null ? Number(auth.yParity) : auth.v != null ? Number(auth.v) - 27 : -1;
  if (rawY !== 0 && rawY !== 1) {
    return { ok: false, hash, delegate, error: `eip7702: yParity must be 0 or 1 (got ${auth.yParity ?? auth.v}).` };
  }

  let r;
  let s;
  try {
    r = parseHexUint(auth.r, 'r');
    s = parseHexUint(auth.s, 's');
  } catch (e) {
    return { ok: false, hash, delegate, error: (e && e.message) || String(e) };
  }

  if (r <= 0n || r >= SECP256K1_N) {
    return { ok: false, hash, delegate, error: 'eip7702: signature r is out of secp256k1 range.' };
  }
  if (s <= 0n || s > SECP256K1_HALF_N) {
    return { ok: false, hash, delegate, error: 'eip7702: signature s violates EIP-2 / EIP-7702 low-s requirement.' };
  }

  const isClearing = delegate === ZERO_ADDR;
  if (isClearing && !allowClearDelegation) {
    return { ok: false, hash, delegate, error: 'eip7702: zero-address clear delegation is disabled.' };
  }

  if (!isClearing && requireAllowlistedDelegate) {
    const allowed = new Set(
      ((policy && policy.allow_eip7702_delegates) || []).map((a) => String(a).toLowerCase()),
    );
    if (!allowed.has(delegate)) {
      return {
        ok: false,
        hash,
        delegate,
        error: `eip7702: delegate ${delegate} is not in policy.allow_eip7702_delegates (fail-closed).`,
      };
    }
  }

  const authority = String(expectedAuthority || auth.authority || '').trim().toLowerCase();
  if (authority) {
    if (!isAddress(authority)) {
      return { ok: false, hash, delegate, error: `eip7702: invalid expectedAuthority "${authority}".` };
    }
    const sig65 = packSignature65(r, s, rawY);
    const verified =
      typeof verifyFn === 'function'
        ? Boolean(verifyFn(authority, hash, sig65))
        : castVerify(authority, hash, sig65, { personal: false });
    if (!verified) {
      return {
        ok: false,
        hash,
        delegate,
        authority,
        error: `eip7702: authorization signature does not verify for authority ${authority}.`,
      };
    }
  }

  return {
    ok: true,
    hash,
    chainId: jsonInteger(cid),
    delegate,
    nonce: jsonInteger(nonce),
    yParity: rawY,
    isClearing,
    authority: authority || null,
    error: '',
  };
}
