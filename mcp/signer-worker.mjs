#!/usr/bin/env node
/**
 * Isolated zero-Foundry Node signer worker (child-process boundary).
 * Decrypts Web3 Secret Storage V3 keystores (scrypt N=262144 + aes-128-ctr)
 * and performs secp256k1 ECDSA signing (RFC 6979 + EIP-2 low-S), verification,
 * and EIP-1559 raw transaction signing in a short-lived child process so the
 * MCP server never touches decrypted private keys. Zero npm dependencies.
 */
import { createDecipheriv, createHmac, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { hexBuf, keccak256, privateToAddress, publicToAddress } from './eth-crypto.mjs';

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HALF_N = N >> 1n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const SCRYPT_MAXMEM = 1024 * 1024 * 1024;
const PERSONAL_PREFIX = Buffer.from('\x19Ethereum Signed Message:\n32', 'utf8');

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a, m) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  if (newR === 0n) throw new Error('modular inverse of zero');
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error('not invertible');
  return t < 0n ? t + m : t;
}

function pointDouble(pt) {
  const [x1, y1, z1] = pt;
  if (z1 === 0n || y1 === 0n) return [0n, 1n, 0n];
  const a = mod(x1 * x1);
  const b = mod(y1 * y1);
  const c = mod(b * b);
  const xb = mod(x1 + b);
  const d = mod(2n * (mod(xb * xb) - a - c));
  const e = mod(3n * a);
  const f = mod(e * e);
  const x3 = mod(f - 2n * d);
  const y3 = mod(e * (d - x3) - 8n * c);
  const z3 = mod(2n * y1 * z1);
  return [x3, y3, z3];
}

function pointAdd(p1, p2) {
  const [x1, y1, z1] = p1;
  const [x2, y2, z2] = p2;
  if (z1 === 0n) return p2;
  if (z2 === 0n) return p1;
  const z1z1 = mod(z1 * z1);
  const z2z2 = mod(z2 * z2);
  const u1 = mod(x1 * z2z2);
  const u2 = mod(x2 * z1z1);
  const s1 = mod(y1 * z2 * z2z2);
  const s2 = mod(y2 * z1 * z1z1);
  const h = mod(u2 - u1);
  const r = mod(s2 - s1);
  if (h === 0n) {
    if (r === 0n) return pointDouble(p1);
    return [0n, 1n, 0n];
  }
  const hh = mod(h * h);
  const hhh = mod(h * hh);
  const v = mod(u1 * hh);
  const x3 = mod(r * r - hhh - 2n * v);
  const y3 = mod(r * (v - x3) - s1 * hhh);
  const z3 = mod(h * z1 * z2);
  return [x3, y3, z3];
}

function pointMul(pt, scalar) {
  let k = mod(scalar, N);
  let acc = [0n, 1n, 0n];
  let addend = pt;
  while (k > 0n) {
    if (k & 1n) acc = pointAdd(acc, addend);
    addend = pointDouble(addend);
    k >>= 1n;
  }
  return acc;
}

function toAffine(pt) {
  const [x, y, z] = pt;
  if (z === 0n) return null;
  const zInv = modInv(z, P);
  const zInv2 = mod(zInv * zInv);
  const zInv3 = mod(zInv2 * zInv);
  return [mod(x * zInv2), mod(y * zInv3)];
}

function bigintToBuf32(v) {
  return Buffer.from(v.toString(16).padStart(64, '0'), 'hex');
}

function hmacSha256(key, parts) {
  const h = createHmac('sha256', key);
  for (const part of parts) h.update(part);
  return h.digest();
}

function personalDigest(hash32, personal) {
  const raw = hexBuf(hash32);
  if (raw.length !== 32) throw new Error('expected 32-byte hash');
  if (!personal) return raw;
  return hexBuf(keccak256(Buffer.concat([PERSONAL_PREFIX, raw])));
}

/**
 * Deterministic RFC 6979 secp256k1 ECDSA signing with EIP-2 low-S normalization.
 */
export function secp256k1SignDigest(privBuf, digestBuf) {
  if (!Buffer.isBuffer(privBuf) || privBuf.length !== 32) throw new Error('invalid private key');
  if (!Buffer.isBuffer(digestBuf) || digestBuf.length !== 32) throw new Error('invalid digest');
  const d = BigInt('0x' + privBuf.toString('hex'));
  if (d <= 0n || d >= N) throw new Error('private key out of range');
  const z = BigInt('0x' + digestBuf.toString('hex'));
  const h1 = bigintToBuf32(z >= N ? z - N : z);

  let v = Buffer.alloc(32, 0x01);
  let kKey = Buffer.alloc(32, 0x00);
  kKey = hmacSha256(kKey, [v, Buffer.from([0x00]), privBuf, h1]);
  v = hmacSha256(kKey, [v]);
  kKey = hmacSha256(kKey, [v, Buffer.from([0x01]), privBuf, h1]);
  v = hmacSha256(kKey, [v]);

  const G = [GX, GY, 1n];
  for (;;) {
    v = hmacSha256(kKey, [v]);
    const k = BigInt('0x' + v.toString('hex'));
    if (k >= 1n && k < N) {
      const aff = toAffine(pointMul(G, k));
      if (aff) {
        const [rx, ry] = aff;
        const r = rx % N;
        if (r !== 0n) {
          let s = mod(modInv(k, N) * mod(z + r * d, N), N);
          if (s !== 0n) {
            let yParity = Number(ry & 1n);
            if (s > HALF_N) {
              s = N - s;
              yParity ^= 1;
            }
            return {
              r,
              s,
              yParity,
              v: 27 + yParity,
              signature:
                '0x' +
                r.toString(16).padStart(64, '0') +
                s.toString(16).padStart(64, '0') +
                (27 + yParity).toString(16).padStart(2, '0'),
            };
          }
        }
      }
    }
    kKey = hmacSha256(kKey, [v, Buffer.from([0x00])]);
    v = hmacSha256(kKey, [v]);
  }
}

/**
 * Recover Ethereum address from a 32-byte digest and 65-byte ECDSA signature.
 */
export function secp256k1RecoverAddress(digestBuf, sigHex) {
  const clean = String(sigHex || '').replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{130}$/.test(clean)) return '';
  const r = BigInt('0x' + clean.slice(0, 64));
  const s = BigInt('0x' + clean.slice(64, 128));
  const rawV = Number.parseInt(clean.slice(128, 130), 16);
  const yParity = rawV === 27 || rawV === 28 ? rawV - 27 : rawV === 0 || rawV === 1 ? rawV : -1;
  if (yParity < 0 || r <= 0n || r >= N || s <= 0n || s >= N || r >= P) return '';

  const y2 = mod(mod(r * r) * r + 7n);
  let y = modPow(y2, (P + 1n) >> 2n, P);
  if (mod(y * y) !== y2) return '';
  if (Number(y & 1n) !== yParity) y = P - y;

  const z = BigInt('0x' + digestBuf.toString('hex'));
  const rInv = modInv(r, N);
  const u1 = mod(-mod(z * rInv, N), N);
  const u2 = mod(s * rInv, N);
  const G = [GX, GY, 1n];
  const R = [r, y, 1n];
  const Q = toAffine(pointAdd(pointMul(G, u1), pointMul(R, u2)));
  if (!Q) return '';
  const pubHex = '0x04' + Q[0].toString(16).padStart(64, '0') + Q[1].toString(16).padStart(64, '0');
  return publicToAddress(pubHex).toLowerCase();
}

export function verifyHashSignature(address, hash32, signature, { personal = true } = {}) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(address || ''))) return false;
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(hash32 || ''))) return false;
  if (!/^0x[0-9a-fA-F]{130}$/.test(String(signature || ''))) return false;
  try {
    const digest = personalDigest(hash32, personal);
    const recovered = secp256k1RecoverAddress(digest, signature);
    return Boolean(recovered && recovered === String(address).toLowerCase());
  } catch {
    return false;
  }
}

function intToMinimalBuf(val) {
  const n = BigInt(val);
  if (n < 0n) throw new Error('negative RLP integer');
  if (n === 0n) return Buffer.alloc(0);
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex');
}

function rlpEncodeLength(len, offset) {
  if (len < 56) return Buffer.from([offset + len]);
  const lenBuf = intToMinimalBuf(BigInt(len));
  return Buffer.concat([Buffer.from([offset + 55 + lenBuf.length]), lenBuf]);
}

export function rlpEncode(input) {
  if (Array.isArray(input)) {
    const body = Buffer.concat(input.map(rlpEncode));
    return Buffer.concat([rlpEncodeLength(body.length, 0xc0), body]);
  }
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buf.length === 1 && buf[0] < 0x80) return buf;
  return Buffer.concat([rlpEncodeLength(buf.length, 0x80), buf]);
}

export function signEip1559Tx(privBuf, tx) {
  const toBuf = tx.to ? hexBuf(tx.to) : Buffer.alloc(0);
  if (toBuf.length !== 0 && toBuf.length !== 20) throw new Error('invalid tx.to address');
  const dataBuf = tx.data && tx.data !== '0x' ? hexBuf(tx.data) : Buffer.alloc(0);
  const fields = [
    intToMinimalBuf(tx.chainId),
    intToMinimalBuf(tx.nonce),
    intToMinimalBuf(tx.maxPriorityFeePerGas),
    intToMinimalBuf(tx.maxFeePerGas),
    intToMinimalBuf(tx.gas),
    toBuf,
    intToMinimalBuf(tx.value || 0n),
    dataBuf,
    [],
  ];
  const unsigned = Buffer.concat([Buffer.from([0x02]), rlpEncode(fields)]);
  const sigHash = hexBuf(keccak256(unsigned));
  const sig = secp256k1SignDigest(privBuf, sigHash);
  const signed = Buffer.concat([
    Buffer.from([0x02]),
    rlpEncode([...fields, intToMinimalBuf(BigInt(sig.yParity)), intToMinimalBuf(sig.r), intToMinimalBuf(sig.s)]),
  ]);
  return '0x' + signed.toString('hex');
}

function decryptStrongKeystore(keystorePath, passwordFile) {
  let j;
  try {
    j = JSON.parse(readFileSync(keystorePath, 'utf8'));
  } catch {
    throw new Error('keystore is not valid JSON.');
  }
  const crypto = j.crypto || {};
  const p = crypto.kdfparams || {};
  if (crypto.kdf !== 'scrypt' || crypto.cipher !== 'aes-128-ctr') {
    throw new Error('keystore must be scrypt + aes-128-ctr');
  }
  if (Number(p.n) !== 262144 || Number(p.r) !== 8 || Number(p.p) !== 1 || Number(p.dklen) !== 32) {
    throw new Error('keystore scrypt must be N=262144, r=8, p=1.');
  }
  const password = readFileSync(passwordFile, 'utf8').replace(/\r?\n$/, '');
  const salt = hexBuf(p.salt);
  const iv = hexBuf((crypto.cipherparams || {}).iv);
  const ct = hexBuf(crypto.ciphertext);
  const expectedMac = hexBuf(crypto.mac);
  const derived = scryptSync(password, salt, 32, { N: 262144, r: 8, p: 1, maxmem: SCRYPT_MAXMEM });
  let priv = null;
  try {
    const computedMac = hexBuf(keccak256(Buffer.concat([derived.subarray(16, 32), ct])));
    if (computedMac.length !== expectedMac.length || !timingSafeEqual(computedMac, expectedMac)) {
      throw new Error('keystore decryption failed: wrong passphrase (MAC mismatch).');
    }
    const decipher = createDecipheriv('aes-128-ctr', derived.subarray(0, 16), iv);
    priv = Buffer.concat([decipher.update(ct), decipher.final()]);
    const addr = privateToAddress(priv).toLowerCase();
    const fileAddr = ('0x' + String(j.address || '').replace(/^0x/i, '')).toLowerCase();
    if (addr !== fileAddr) {
      priv.fill(0);
      throw new Error('keystore address does not match the decrypted key.');
    }
    return { priv, address: addr };
  } finally {
    derived.fill(0);
  }
}

function parseWorkerArgs(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--no-hash') {
      flags.noHash = true;
    } else if (a.startsWith('--') && i + 1 < argv.length) {
      flags[a.slice(2)] = argv[++i];
    } else {
      pos.push(a);
    }
  }
  return { flags, pos };
}

function runWorkerCli(argv) {
  const cmd = argv[0];
  const { flags, pos } = parseWorkerArgs(argv.slice(1));

  if (cmd === 'address') {
    const { priv, address } = decryptStrongKeystore(flags.keystore, flags['password-file']);
    priv.fill(0);
    process.stdout.write(address + '\n');
    return 0;
  }

  if (cmd === 'sign') {
    const hash32 = pos[0];
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(hash32 || ''))) {
      throw new Error('signer-worker signs a 32-byte 0x-hex hash.');
    }
    const { priv } = decryptStrongKeystore(flags.keystore, flags['password-file']);
    try {
      const digest = personalDigest(hash32, !flags.noHash);
      const { signature } = secp256k1SignDigest(priv, digest);
      process.stdout.write(signature + '\n');
      return 0;
    } finally {
      priv.fill(0);
    }
  }

  if (cmd === 'verify') {
    const [hash32, signature] = pos;
    const ok = verifyHashSignature(flags.address, hash32, signature, { personal: !flags.noHash });
    return ok ? 0 : 1;
  }

  if (cmd === 'mktx') {
    const [to, data = '0x'] = pos;
    const { priv } = decryptStrongKeystore(flags.keystore, flags['password-file']);
    try {
      const raw = signEip1559Tx(priv, {
        chainId: BigInt(flags.chain),
        nonce: BigInt(flags.nonce),
        gas: BigInt(flags['gas-limit']),
        maxPriorityFeePerGas: BigInt(flags['priority-gas-price']),
        maxFeePerGas: BigInt(flags['gas-price']),
        value: BigInt(flags.value || '0'),
        to,
        data,
      });
      process.stdout.write(raw + '\n');
      return 0;
    } finally {
      priv.fill(0);
    }
  }

  throw new Error(`Unknown signer-worker command: ${cmd || '(none)'}`);
}

const isMain = process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);
if (isMain) {
  try {
    process.exit(runWorkerCli(process.argv.slice(2)));
  } catch (e) {
    process.stderr.write(((e && e.message) || String(e)) + '\n');
    process.exit(1);
  }
}
