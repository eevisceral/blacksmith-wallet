/**
 * Pure-Node FIPS 205 SLH-DSA-SHA2-128s reference signer & verifier (test/vector harness only).
 * Implements NIST FIPS 205 Section 11.2.1 (Category 1: n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30).
 */

import { createHash, createHmac } from 'node:crypto';

const N = 16;
const H = 63;
const D = 7;
const HP = 9; // h / d
const A = 12;
const K = 14;
const W = 16;
const LEN1 = 32; // 2 * n
const LEN2 = 3;
const LEN = 35; // LEN1 + LEN2
const M_BYTES = 30;
const SIG_LEN = 7856;

// FIPS 205 ADRS types
const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_FORS_TREE = 3;
const ADRS_FORS_ROOTS = 4;
const ADRS_WOTS_PRF = 5;
const ADRS_FORS_PRF = 6;

const ZERO_PAD_48 = new Uint8Array(64 - N); // 48 zero bytes

function sha256(...chunks) {
  const h = createHash('sha256');
  for (const c of chunks) h.update(c);
  return new Uint8Array(h.digest());
}

function hmacSha256(key, ...chunks) {
  const h = createHmac('sha256', key);
  for (const c of chunks) h.update(c);
  return new Uint8Array(h.digest());
}

/**
 * Compressed 22-byte ADRS^c for SHA2-128s:
 * [0]     layer (1B)
 * [1..9)  tree  (8B BE uint64)
 * [9]     type  (1B)
 * [10..14) word1 (keyPair, 4B BE)
 * [14..18) word2 (chain / treeHeight, 4B BE)
 * [18..22) word3 (hash / treeIndex, 4B BE)
 */
function makeAdrs(layer = 0, tree = 0n, type = 0, w1 = 0, w2 = 0, w3 = 0) {
  const a = new Uint8Array(22);
  a[0] = layer & 0xff;
  let t = BigInt(tree);
  for (let i = 8; i >= 1; i--) {
    a[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  a[9] = type & 0xff;
  setU32(a, 10, w1);
  setU32(a, 14, w2);
  setU32(a, 18, w3);
  return a;
}

function setU32(buf, off, val) {
  const v = val >>> 0;
  buf[off] = (v >>> 24) & 0xff;
  buf[off + 1] = (v >>> 16) & 0xff;
  buf[off + 2] = (v >>> 8) & 0xff;
  buf[off + 3] = v & 0xff;
}

function fHash(pkSeed, adrs, msg) {
  return sha256(pkSeed, ZERO_PAD_48, adrs, msg).subarray(0, N);
}

function prf(pkSeed, skSeed, adrs) {
  return sha256(pkSeed, ZERO_PAD_48, adrs, skSeed).subarray(0, N);
}

function prfMsg(skPrf, optRand, msgPrime) {
  return hmacSha256(skPrf, optRand, msgPrime).subarray(0, N);
}

function hMsg(r, pkSeed, pkRoot, msgPrime) {
  const inner = sha256(r, pkSeed, pkRoot, msgPrime);
  const ctr = new Uint8Array(4); // 0x00000000 (MGF1 counter 0 covers 30 <= 32 bytes)
  return sha256(r, pkSeed, inner, ctr).subarray(0, M_BYTES);
}

function chain(x, start, steps, pkSeed, adrs) {
  let tmp = x;
  for (let i = start; i < start + steps; i++) {
    setU32(adrs, 18, i);
    tmp = fHash(pkSeed, adrs, tmp);
  }
  return tmp;
}

function msgToWotsDigits(msg16) {
  const digits = new Uint8Array(LEN);
  let csum = 0;
  for (let i = 0; i < N; i++) {
    const hi = (msg16[i] >>> 4) & 0x0f;
    const lo = msg16[i] & 0x0f;
    digits[2 * i] = hi;
    digits[2 * i + 1] = lo;
    csum += (W - 1 - hi) + (W - 1 - lo);
  }
  digits[32] = (csum >>> 8) & 0x0f;
  digits[33] = (csum >>> 4) & 0x0f;
  digits[34] = csum & 0x0f;
  return digits;
}

function wotsPkGen(skSeed, pkSeed, layer, tree, keyPair) {
  const skAdrs = makeAdrs(layer, tree, ADRS_WOTS_PRF, keyPair, 0, 0);
  const hashAdrs = makeAdrs(layer, tree, ADRS_WOTS_HASH, keyPair, 0, 0);
  const tmp = new Uint8Array(LEN * N);
  for (let i = 0; i < LEN; i++) {
    setU32(skAdrs, 14, i);
    const sk = prf(pkSeed, skSeed, skAdrs);
    setU32(hashAdrs, 14, i);
    const pkPart = chain(sk, 0, W - 1, pkSeed, hashAdrs);
    tmp.set(pkPart, i * N);
  }
  const pkAdrs = makeAdrs(layer, tree, ADRS_WOTS_PK, keyPair, 0, 0);
  return fHash(pkSeed, pkAdrs, tmp);
}

function wotsSign(msg16, skSeed, pkSeed, layer, tree, keyPair) {
  const digits = msgToWotsDigits(msg16);
  const skAdrs = makeAdrs(layer, tree, ADRS_WOTS_PRF, keyPair, 0, 0);
  const hashAdrs = makeAdrs(layer, tree, ADRS_WOTS_HASH, keyPair, 0, 0);
  const sig = new Uint8Array(LEN * N);
  for (let i = 0; i < LEN; i++) {
    setU32(skAdrs, 14, i);
    const sk = prf(pkSeed, skSeed, skAdrs);
    setU32(hashAdrs, 14, i);
    const part = chain(sk, 0, digits[i], pkSeed, hashAdrs);
    sig.set(part, i * N);
  }
  return sig;
}

function wotsPkFromSig(sigWots, msg16, pkSeed, layer, tree, keyPair) {
  const digits = msgToWotsDigits(msg16);
  const hashAdrs = makeAdrs(layer, tree, ADRS_WOTS_HASH, keyPair, 0, 0);
  const tmp = new Uint8Array(LEN * N);
  for (let i = 0; i < LEN; i++) {
    setU32(hashAdrs, 14, i);
    const part = chain(sigWots.subarray(i * N, (i + 1) * N), digits[i], W - 1 - digits[i], pkSeed, hashAdrs);
    tmp.set(part, i * N);
  }
  const pkAdrs = makeAdrs(layer, tree, ADRS_WOTS_PK, keyPair, 0, 0);
  return fHash(pkSeed, pkAdrs, tmp);
}

function xmssNode(skSeed, i, z, pkSeed, layer, tree) {
  if (z === 0) {
    return wotsPkGen(skSeed, pkSeed, layer, tree, i);
  }
  const left = xmssNode(skSeed, 2 * i, z - 1, pkSeed, layer, tree);
  const right = xmssNode(skSeed, 2 * i + 1, z - 1, pkSeed, layer, tree);
  const adrs = makeAdrs(layer, tree, ADRS_TREE, 0, z, i);
  const pair = new Uint8Array(2 * N);
  pair.set(left, 0);
  pair.set(right, N);
  return fHash(pkSeed, adrs, pair);
}

function xmssSignAndRoot(msg16, skSeed, idx, pkSeed, layer, tree) {
  // Compute all 512 leaves once for this XMSS tree (height 9 -> 512 leaves)
  const numLeaves = 1 << HP;
  let level = new Array(numLeaves);
  for (let i = 0; i < numLeaves; i++) {
    level[i] = wotsPkGen(skSeed, pkSeed, layer, tree, i);
  }
  const auth = new Uint8Array(HP * N);
  let curIdx = idx;
  for (let z = 0; z < HP; z++) {
    auth.set(level[curIdx ^ 1], z * N);
    const nextLen = level.length >> 1;
    const next = new Array(nextLen);
    const pair = new Uint8Array(2 * N);
    for (let i = 0; i < nextLen; i++) {
      pair.set(level[2 * i], 0);
      pair.set(level[2 * i + 1], N);
      const adrs = makeAdrs(layer, tree, ADRS_TREE, 0, z + 1, i);
      next[i] = fHash(pkSeed, adrs, pair);
    }
    level = next;
    curIdx >>= 1;
  }
  const sigWots = wotsSign(msg16, skSeed, pkSeed, layer, tree, idx);
  const sigXmss = new Uint8Array((LEN + HP) * N);
  sigXmss.set(sigWots, 0);
  sigXmss.set(auth, LEN * N);
  return { sigXmss, root: level[0] };
}

function xmssPkFromSig(idx, sigXmss, msg16, pkSeed, layer, tree) {
  let node = wotsPkFromSig(sigXmss.subarray(0, LEN * N), msg16, pkSeed, layer, tree, idx);
  const adrs = makeAdrs(layer, tree, ADRS_TREE, 0, 0, idx);
  const pair = new Uint8Array(2 * N);
  let treeIdx = idx;
  for (let k = 0; k < HP; k++) {
    const auth = sigXmss.subarray((LEN + k) * N, (LEN + k + 1) * N);
    setU32(adrs, 14, k + 1);
    if (((idx >>> k) & 1) === 0) {
      treeIdx = treeIdx >>> 1;
      setU32(adrs, 18, treeIdx);
      pair.set(node, 0);
      pair.set(auth, N);
    } else {
      treeIdx = (treeIdx - 1) >>> 1;
      setU32(adrs, 18, treeIdx);
      pair.set(auth, 0);
      pair.set(node, N);
    }
    node = fHash(pkSeed, adrs, pair);
  }
  return node;
}

function base2b12(md) {
  // 21 bytes = 168 bits -> 14 12-bit integers (big-endian bit order)
  const out = new Uint16Array(K);
  let bits = 0;
  let total = 0;
  let byteIdx = 0;
  for (let i = 0; i < K; i++) {
    while (bits < A) {
      total = (total << 8) | md[byteIdx++];
      bits += 8;
    }
    bits -= A;
    out[i] = (total >>> bits) & 0xfff;
  }
  return out;
}

function forsSignAndPk(md, skSeed, pkSeed, idxTree, idxLeaf) {
  const indices = base2b12(md);
  const sigFors = new Uint8Array(K * (1 + A) * N);
  const roots = new Uint8Array(K * N);
  const treeLeaves = 1 << A; // 4096

  for (let i = 0; i < K; i++) {
    const offsetBase = i * treeLeaves;
    const target = indices[i];
    const prfAdrs = makeAdrs(0, idxTree, ADRS_FORS_PRF, idxLeaf, 0, 0);
    const leafAdrs = makeAdrs(0, idxTree, ADRS_FORS_TREE, idxLeaf, 0, 0);

    let level = new Array(treeLeaves);
    let targetSk = null;
    for (let l = 0; l < treeLeaves; l++) {
      setU32(prfAdrs, 18, offsetBase + l);
      const sk = prf(pkSeed, skSeed, prfAdrs);
      if (l === target) targetSk = sk;
      setU32(leafAdrs, 18, offsetBase + l);
      level[l] = fHash(pkSeed, leafAdrs, sk);
    }

    const baseOff = i * (1 + A) * N;
    sigFors.set(targetSk, baseOff);

    let curIdx = target;
    const pair = new Uint8Array(2 * N);
    for (let z = 0; z < A; z++) {
      sigFors.set(level[curIdx ^ 1], baseOff + (1 + z) * N);
      const nextLen = level.length >> 1;
      const next = new Array(nextLen);
      const zBase = (offsetBase >>> (z + 1));
      for (let j = 0; j < nextLen; j++) {
        pair.set(level[2 * j], 0);
        pair.set(level[2 * j + 1], N);
        const adrs = makeAdrs(0, idxTree, ADRS_FORS_TREE, idxLeaf, z + 1, zBase + j);
        next[j] = fHash(pkSeed, adrs, pair);
      }
      level = next;
      curIdx >>= 1;
    }
    roots.set(level[0], i * N);
  }

  const rootAdrs = makeAdrs(0, idxTree, ADRS_FORS_ROOTS, idxLeaf, 0, 0);
  const pkFors = fHash(pkSeed, rootAdrs, roots);
  return { sigFors, pkFors };
}

function forsPkFromSig(sigFors, md, pkSeed, idxTree, idxLeaf) {
  const indices = base2b12(md);
  const roots = new Uint8Array(K * N);
  const adrs = makeAdrs(0, idxTree, ADRS_FORS_TREE, idxLeaf, 0, 0);
  const pair = new Uint8Array(2 * N);

  for (let i = 0; i < K; i++) {
    const baseOff = i * (1 + A) * N;
    const sk = sigFors.subarray(baseOff, baseOff + N);
    let treeIdx = (i << A) + indices[i];
    setU32(adrs, 14, 0);
    setU32(adrs, 18, treeIdx);
    let node = fHash(pkSeed, adrs, sk);

    for (let j = 0; j < A; j++) {
      const auth = sigFors.subarray(baseOff + (1 + j) * N, baseOff + (2 + j) * N);
      setU32(adrs, 14, j + 1);
      if (((indices[i] >>> j) & 1) === 0) {
        treeIdx = treeIdx >>> 1;
        setU32(adrs, 18, treeIdx);
        pair.set(node, 0);
        pair.set(auth, N);
      } else {
        treeIdx = (treeIdx - 1) >>> 1;
        setU32(adrs, 18, treeIdx);
        pair.set(auth, 0);
        pair.set(node, N);
      }
      node = fHash(pkSeed, adrs, pair);
    }
    roots.set(node, i * N);
  }

  const rootAdrs = makeAdrs(0, idxTree, ADRS_FORS_ROOTS, idxLeaf, 0, 0);
  return fHash(pkSeed, rootAdrs, roots);
}

/**
 * Deterministic keygen from 48-byte seed = skSeed(16) || skPrf(16) || pkSeed(16).
 */
export function slhKeygen(seed48) {
  if (seed48.length !== 48) throw new Error('seed48 must be 48 bytes');
  const skSeed = seed48.subarray(0, 16);
  const skPrf = seed48.subarray(16, 32);
  const pkSeed = seed48.subarray(32, 48);
  const pkRoot = xmssNode(skSeed, 0, HP, pkSeed, D - 1, 0n);
  const pk = new Uint8Array(32);
  pk.set(pkSeed, 0);
  pk.set(pkRoot, 16);
  const sk = new Uint8Array(64);
  sk.set(skSeed, 0);
  sk.set(skPrf, 16);
  sk.set(pkSeed, 32);
  sk.set(pkRoot, 48);
  return { pk, sk };
}

/**
 * Internal FIPS 205 verify (Algorithm 20: slh_verify_internal).
 */
export function slhVerifyInternal(msgPrime, sig, pk) {
  if (pk.length !== 32 || sig.length !== SIG_LEN) return false;
  const pkSeed = pk.subarray(0, 16);
  const pkRoot = pk.subarray(16, 32);
  const r = sig.subarray(0, 16);
  const sigFors = sig.subarray(16, 16 + K * (1 + A) * N);
  const sigHt = sig.subarray(16 + K * (1 + A) * N);

  const digest = hMsg(r, pkSeed, pkRoot, msgPrime);
  const md = digest.subarray(0, 21);
  let idxTree = 0n;
  for (let i = 21; i < 28; i++) idxTree = (idxTree << 8n) | BigInt(digest[i]);
  idxTree &= (1n << 54n) - 1n;
  let idxLeaf = ((digest[28] << 8) | digest[29]) & 0x1ff;

  let node = forsPkFromSig(sigFors, md, pkSeed, idxTree, idxLeaf);
  const xmssSize = (LEN + HP) * N;
  for (let layer = 0; layer < D; layer++) {
    const sigXmss = sigHt.subarray(layer * xmssSize, (layer + 1) * xmssSize);
    node = xmssPkFromSig(idxLeaf, sigXmss, node, pkSeed, layer, idxTree);
    idxLeaf = Number(idxTree & 0x1ffn);
    idxTree >>= 9n;
  }

  for (let i = 0; i < N; i++) {
    if (node[i] !== pkRoot[i]) return false;
  }
  return true;
}

/**
 * Pure external FIPS 205 verify (Algorithm 24: slh_verify with context).
 */
export function slhVerifyExternal(msg, sig, pk, ctx = new Uint8Array(0)) {
  if (ctx.length > 255) return false;
  const msgPrime = new Uint8Array(2 + ctx.length + msg.length);
  msgPrime[0] = 0x00;
  msgPrime[1] = ctx.length;
  msgPrime.set(ctx, 2);
  msgPrime.set(msg, 2 + ctx.length);
  return slhVerifyInternal(msgPrime, sig, pk);
}

/**
 * Internal FIPS 205 sign (Algorithm 19: slh_sign_internal).
 * Deterministic when optRand is null (uses pkSeed); hedged when 16-byte optRand is provided.
 */
export function slhSignInternal(msgPrime, sk, optRand = null) {
  if (sk.length !== 64) throw new Error('sk must be 64 bytes');
  if (optRand !== null && optRand.length !== N) throw new Error('optRand must be 16 bytes');
  const skSeed = sk.subarray(0, 16);
  const skPrf = sk.subarray(16, 32);
  const pkSeed = sk.subarray(32, 48);
  const pkRoot = sk.subarray(48, 64);

  const r = prfMsg(skPrf, optRand ?? pkSeed, msgPrime);
  const digest = hMsg(r, pkSeed, pkRoot, msgPrime);
  const md = digest.subarray(0, 21);
  let idxTree = 0n;
  for (let i = 21; i < 28; i++) idxTree = (idxTree << 8n) | BigInt(digest[i]);
  idxTree &= (1n << 54n) - 1n;
  let idxLeaf = ((digest[28] << 8) | digest[29]) & 0x1ff;

  const { sigFors, pkFors } = forsSignAndPk(md, skSeed, pkSeed, idxTree, idxLeaf);
  const sig = new Uint8Array(SIG_LEN);
  sig.set(r, 0);
  sig.set(sigFors, 16);

  let cur = pkFors;
  const xmssSize = (LEN + HP) * N;
  let off = 16 + sigFors.length;
  for (let layer = 0; layer < D; layer++) {
    const { sigXmss, root } = xmssSignAndRoot(cur, skSeed, idxLeaf, pkSeed, layer, idxTree);
    sig.set(sigXmss, off);
    off += xmssSize;
    cur = root;
    idxLeaf = Number(idxTree & 0x1ffn);
    idxTree >>= 9n;
  }
  return sig;
}

/**
 * Pure external FIPS 205 sign (empty context by default; deterministic unless optRand is provided).
 */
export function slhSignExternal(msg, sk, ctx = new Uint8Array(0), optRand = null) {
  if (ctx.length > 255) throw new Error('ctx too long');
  const msgPrime = new Uint8Array(2 + ctx.length + msg.length);
  msgPrime[0] = 0x00;
  msgPrime[1] = ctx.length;
  msgPrime.set(ctx, 2);
  msgPrime.set(msg, 2 + ctx.length);
  return slhSignInternal(msgPrime, sk, optRand);
}
