//! Pure-Rust NIST FIPS 205 SLH-DSA-SHA2-128s implementation.
//!
//! Parameter set (FIPS 205 Section 11.2.1, Category 1):
//! n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4 (w = 16), m = 30.
//! Public key: 32 bytes (pkSeed || pkRoot).
//! Secret key: 64 bytes (skSeed || skPrf || pkSeed || pkRoot).
//! Signature: 7,856 bytes.
//! Pure external mode with empty context: M' = 0x00 || 0x00 || M.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{PK_LEN, SEED_LEN, SIG_LEN, SK_LEN};

const N: usize = 16;
const D: usize = 7;
const HP: usize = 9; // h / d = 63 / 7
const A: usize = 12;
const K: usize = 14;
const W: usize = 16;
const LEN: usize = 35; // 2*n + 3
const M_BYTES: usize = 30;

const ADRS_WOTS_HASH: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE: u8 = 2;
const ADRS_FORS_TREE: u8 = 3;
const ADRS_FORS_ROOTS: u8 = 4;
const ADRS_WOTS_PRF: u8 = 5;
const ADRS_FORS_PRF: u8 = 6;

const ZERO_PAD_48: [u8; 64 - N] = [0u8; 48];

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(pub [u8; PK_LEN]);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey(0x{})", hex::encode(self.0))
    }
}

impl PublicKey {
    pub fn as_bytes(&self) -> &[u8; PK_LEN] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SK_LEN]);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl SecretKey {
    pub fn from_bytes(bytes: [u8; SK_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SK_LEN] {
        &self.0
    }

    pub fn public_key(&self) -> PublicKey {
        let mut pk = [0u8; PK_LEN];
        pk.copy_from_slice(&self.0[32..64]);
        PublicKey(pk)
    }
}

#[derive(Clone)]
pub struct Keypair {
    pub pk: PublicKey,
    pub sk: SecretKey,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("pk", &self.pk)
            .field("sk", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidContextLength,
    SelfVerificationFailed,
    RngFailed,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidContextLength => f.write_str("FIPS 205 context exceeds 255 bytes"),
            Self::SelfVerificationFailed => {
                f.write_str("verify-before-export failed: generated signature did not verify")
            }
            Self::RngFailed => f.write_str("OS CSPRNG failed while generating hedged opt_rand"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[inline]
fn make_adrs(layer: u8, tree: u64, adrs_type: u8, w1: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = adrs_type;
    a[10..14].copy_from_slice(&w1.to_be_bytes());
    a[14..18].copy_from_slice(&w2.to_be_bytes());
    a[18..22].copy_from_slice(&w3.to_be_bytes());
    a
}

#[inline]
fn set_u32(buf: &mut [u8; 22], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
}

#[inline]
fn f_hash(pk_seed: &[u8; N], adrs: &[u8; 22], msg: &[u8]) -> [u8; N] {
    let mut h = Sha256::new();
    h.update(pk_seed);
    h.update(ZERO_PAD_48);
    h.update(adrs);
    h.update(msg);
    let digest = h.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

#[inline]
fn prf(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &[u8; 22]) -> [u8; N] {
    f_hash(pk_seed, adrs, sk_seed)
}

fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg_prime: &[u8]) -> [u8; N] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(sk_prf).expect("HMAC accepts any key size");
    mac.update(opt_rand);
    mac.update(msg_prime);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; N];
    out.copy_from_slice(&result[..N]);
    out
}

fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg_prime: &[u8]) -> [u8; M_BYTES] {
    let mut inner_h = Sha256::new();
    inner_h.update(r);
    inner_h.update(pk_seed);
    inner_h.update(pk_root);
    inner_h.update(msg_prime);
    let inner = inner_h.finalize();

    let mut outer_h = Sha256::new();
    outer_h.update(r);
    outer_h.update(pk_seed);
    outer_h.update(inner);
    outer_h.update([0u8; 4]); // MGF1 counter 0 covers 30 <= 32 bytes
    let digest = outer_h.finalize();

    let mut out = [0u8; M_BYTES];
    out.copy_from_slice(&digest[..M_BYTES]);
    out
}

#[inline]
fn chain(x: &[u8; N], start: usize, steps: usize, pk_seed: &[u8; N], adrs: &mut [u8; 22]) -> [u8; N] {
    let mut tmp = *x;
    for i in start..(start + steps) {
        set_u32(adrs, 18, i as u32);
        tmp = f_hash(pk_seed, adrs, &tmp);
    }
    tmp
}

fn msg_to_wots_digits(msg16: &[u8; N]) -> [u8; LEN] {
    let mut digits = [0u8; LEN];
    let mut csum: u32 = 0;
    for i in 0..N {
        let hi = (msg16[i] >> 4) & 0x0f;
        let lo = msg16[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (W as u32 - 1 - hi as u32) + (W as u32 - 1 - lo as u32);
    }
    digits[32] = ((csum >> 8) & 0x0f) as u8;
    digits[33] = ((csum >> 4) & 0x0f) as u8;
    digits[34] = (csum & 0x0f) as u8;
    digits
}

fn wots_pk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], layer: u8, tree: u64, key_pair: u32) -> [u8; N] {
    let mut sk_adrs = make_adrs(layer, tree, ADRS_WOTS_PRF, key_pair, 0, 0);
    let mut hash_adrs = make_adrs(layer, tree, ADRS_WOTS_HASH, key_pair, 0, 0);
    let mut tmp = [0u8; LEN * N];
    for i in 0..LEN {
        set_u32(&mut sk_adrs, 14, i as u32);
        let mut sk = prf(pk_seed, sk_seed, &sk_adrs);
        set_u32(&mut hash_adrs, 14, i as u32);
        let pk_part = chain(&sk, 0, W - 1, pk_seed, &mut hash_adrs);
        sk.zeroize();
        tmp[i * N..(i + 1) * N].copy_from_slice(&pk_part);
    }
    let pk_adrs = make_adrs(layer, tree, ADRS_WOTS_PK, key_pair, 0, 0);
    f_hash(pk_seed, &pk_adrs, &tmp)
}

fn wots_sign(
    msg16: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    layer: u8,
    tree: u64,
    key_pair: u32,
) -> [u8; LEN * N] {
    let digits = msg_to_wots_digits(msg16);
    let mut sk_adrs = make_adrs(layer, tree, ADRS_WOTS_PRF, key_pair, 0, 0);
    let mut hash_adrs = make_adrs(layer, tree, ADRS_WOTS_HASH, key_pair, 0, 0);
    let mut sig = [0u8; LEN * N];
    for i in 0..LEN {
        set_u32(&mut sk_adrs, 14, i as u32);
        let mut sk = prf(pk_seed, sk_seed, &sk_adrs);
        set_u32(&mut hash_adrs, 14, i as u32);
        let part = chain(&sk, 0, digits[i] as usize, pk_seed, &mut hash_adrs);
        sk.zeroize();
        sig[i * N..(i + 1) * N].copy_from_slice(&part);
    }
    sig
}

fn wots_pk_from_sig(
    sig_wots: &[u8],
    msg16: &[u8; N],
    pk_seed: &[u8; N],
    layer: u8,
    tree: u64,
    key_pair: u32,
) -> [u8; N] {
    let digits = msg_to_wots_digits(msg16);
    let mut hash_adrs = make_adrs(layer, tree, ADRS_WOTS_HASH, key_pair, 0, 0);
    let mut tmp = [0u8; LEN * N];
    for i in 0..LEN {
        set_u32(&mut hash_adrs, 14, i as u32);
        let mut start_node = [0u8; N];
        start_node.copy_from_slice(&sig_wots[i * N..(i + 1) * N]);
        let d = digits[i] as usize;
        let part = chain(&start_node, d, W - 1 - d, pk_seed, &mut hash_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&part);
    }
    let pk_adrs = make_adrs(layer, tree, ADRS_WOTS_PK, key_pair, 0, 0);
    f_hash(pk_seed, &pk_adrs, &tmp)
}

fn xmss_node(
    sk_seed: &[u8; N],
    i: u32,
    z: u32,
    pk_seed: &[u8; N],
    layer: u8,
    tree: u64,
) -> [u8; N] {
    if z == 0 {
        return wots_pk_gen(sk_seed, pk_seed, layer, tree, i);
    }
    let left = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, layer, tree);
    let right = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, layer, tree);
    let adrs = make_adrs(layer, tree, ADRS_TREE, 0, z, i);
    let mut pair = [0u8; 2 * N];
    pair[..N].copy_from_slice(&left);
    pair[N..].copy_from_slice(&right);
    f_hash(pk_seed, &adrs, &pair)
}

fn xmss_sign_and_root(
    msg16: &[u8; N],
    sk_seed: &[u8; N],
    idx: u32,
    pk_seed: &[u8; N],
    layer: u8,
    tree: u64,
) -> ([u8; (LEN + HP) * N], [u8; N]) {
    let num_leaves = 1usize << HP; // 512
    let mut level: Vec<[u8; N]> = (0..num_leaves)
        .map(|i| wots_pk_gen(sk_seed, pk_seed, layer, tree, i as u32))
        .collect();
    let mut auth = [0u8; HP * N];
    let mut cur_idx = idx as usize;
    let mut pair = [0u8; 2 * N];
    for z in 0..HP {
        auth[z * N..(z + 1) * N].copy_from_slice(&level[cur_idx ^ 1]);
        let next_len = level.len() >> 1;
        let mut next = Vec::with_capacity(next_len);
        for i in 0..next_len {
            pair[..N].copy_from_slice(&level[2 * i]);
            pair[N..].copy_from_slice(&level[2 * i + 1]);
            let adrs = make_adrs(layer, tree, ADRS_TREE, 0, (z + 1) as u32, i as u32);
            next.push(f_hash(pk_seed, &adrs, &pair));
        }
        level = next;
        cur_idx >>= 1;
    }
    let sig_wots = wots_sign(msg16, sk_seed, pk_seed, layer, tree, idx);
    let mut sig_xmss = [0u8; (LEN + HP) * N];
    sig_xmss[..LEN * N].copy_from_slice(&sig_wots);
    sig_xmss[LEN * N..].copy_from_slice(&auth);
    (sig_xmss, level[0])
}

fn xmss_pk_from_sig(
    idx: u32,
    sig_xmss: &[u8],
    msg16: &[u8; N],
    pk_seed: &[u8; N],
    layer: u8,
    tree: u64,
) -> [u8; N] {
    let mut node = wots_pk_from_sig(&sig_xmss[..LEN * N], msg16, pk_seed, layer, tree, idx);
    let mut adrs = make_adrs(layer, tree, ADRS_TREE, 0, 0, idx);
    let mut pair = [0u8; 2 * N];
    let mut tree_idx = idx;
    for k in 0..HP {
        let auth = &sig_xmss[(LEN + k) * N..(LEN + k + 1) * N];
        set_u32(&mut adrs, 14, (k + 1) as u32);
        if ((idx >> k) & 1) == 0 {
            tree_idx >>= 1;
            set_u32(&mut adrs, 18, tree_idx);
            pair[..N].copy_from_slice(&node);
            pair[N..].copy_from_slice(auth);
        } else {
            tree_idx = (tree_idx - 1) >> 1;
            set_u32(&mut adrs, 18, tree_idx);
            pair[..N].copy_from_slice(auth);
            pair[N..].copy_from_slice(&node);
        }
        node = f_hash(pk_seed, &adrs, &pair);
    }
    node
}

fn base2b_12(md: &[u8]) -> [u16; K] {
    let mut out = [0u16; K];
    let mut bits: u32 = 0;
    let mut total: u32 = 0;
    let mut byte_idx = 0usize;
    for slot in &mut out {
        while bits < A as u32 {
            total = (total << 8) | md[byte_idx] as u32;
            byte_idx += 1;
            bits += 8;
        }
        bits -= A as u32;
        *slot = ((total >> bits) & 0x0fff) as u16;
    }
    out
}

fn fors_sign_and_pk(
    md: &[u8],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    idx_tree: u64,
    idx_leaf: u32,
) -> (Vec<u8>, [u8; N]) {
    let indices = base2b_12(md);
    let mut sig_fors = vec![0u8; K * (1 + A) * N];
    let mut roots = [0u8; K * N];
    let tree_leaves = 1usize << A; // 4096

    for i in 0..K {
        let offset_base = (i * tree_leaves) as u32;
        let target = indices[i] as usize;
        let mut prf_adrs = make_adrs(0, idx_tree, ADRS_FORS_PRF, idx_leaf, 0, 0);
        let mut leaf_adrs = make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, 0, 0);

        let mut level = Vec::with_capacity(tree_leaves);
        let mut target_sk = [0u8; N];
        for l in 0..tree_leaves {
            set_u32(&mut prf_adrs, 18, offset_base + l as u32);
            let mut sk = prf(pk_seed, sk_seed, &prf_adrs);
            if l == target {
                target_sk = sk;
            }
            set_u32(&mut leaf_adrs, 18, offset_base + l as u32);
            let leaf = f_hash(pk_seed, &leaf_adrs, &sk);
            sk.zeroize();
            level.push(leaf);
        }

        let base_off = i * (1 + A) * N;
        sig_fors[base_off..base_off + N].copy_from_slice(&target_sk);
        target_sk.zeroize();

        let mut cur_idx = target;
        let mut pair = [0u8; 2 * N];
        for z in 0..A {
            sig_fors[base_off + (1 + z) * N..base_off + (2 + z) * N]
                .copy_from_slice(&level[cur_idx ^ 1]);
            let next_len = level.len() >> 1;
            let mut next = Vec::with_capacity(next_len);
            let z_base = offset_base >> (z + 1);
            for j in 0..next_len {
                pair[..N].copy_from_slice(&level[2 * j]);
                pair[N..].copy_from_slice(&level[2 * j + 1]);
                let adrs = make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, (z + 1) as u32, z_base + j as u32);
                next.push(f_hash(pk_seed, &adrs, &pair));
            }
            level = next;
            cur_idx >>= 1;
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&level[0]);
    }

    let root_adrs = make_adrs(0, idx_tree, ADRS_FORS_ROOTS, idx_leaf, 0, 0);
    let pk_fors = f_hash(pk_seed, &root_adrs, &roots);
    (sig_fors, pk_fors)
}

fn fors_pk_from_sig(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8; N],
    idx_tree: u64,
    idx_leaf: u32,
) -> [u8; N] {
    let indices = base2b_12(md);
    let mut roots = [0u8; K * N];
    let mut adrs = make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, 0, 0);
    let mut pair = [0u8; 2 * N];

    for i in 0..K {
        let base_off = i * (1 + A) * N;
        let sk = &sig_fors[base_off..base_off + N];
        let mut tree_idx = ((i as u32) << A) + indices[i] as u32;
        set_u32(&mut adrs, 14, 0);
        set_u32(&mut adrs, 18, tree_idx);
        let mut node = f_hash(pk_seed, &adrs, sk);

        for j in 0..A {
            let auth = &sig_fors[base_off + (1 + j) * N..base_off + (2 + j) * N];
            set_u32(&mut adrs, 14, (j + 1) as u32);
            if ((indices[i] >> j) & 1) == 0 {
                tree_idx >>= 1;
                set_u32(&mut adrs, 18, tree_idx);
                pair[..N].copy_from_slice(&node);
                pair[N..].copy_from_slice(auth);
            } else {
                tree_idx = (tree_idx - 1) >> 1;
                set_u32(&mut adrs, 18, tree_idx);
                pair[..N].copy_from_slice(auth);
                pair[N..].copy_from_slice(&node);
            }
            node = f_hash(pk_seed, &adrs, &pair);
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let root_adrs = make_adrs(0, idx_tree, ADRS_FORS_ROOTS, idx_leaf, 0, 0);
    f_hash(pk_seed, &root_adrs, &roots)
}

/// Deterministic FIPS 205 keygen from 48-byte seed = skSeed(16) || skPrf(16) || pkSeed(16).
pub fn keygen_from_seed(seed48: &[u8; SEED_LEN]) -> Keypair {
    let mut sk_seed: [u8; N] = seed48[0..16].try_into().unwrap();
    let mut sk_prf: [u8; N] = seed48[16..32].try_into().unwrap();
    let pk_seed: [u8; N] = seed48[32..48].try_into().unwrap();

    let pk_root = xmss_node(&sk_seed, 0, HP as u32, &pk_seed, (D - 1) as u8, 0);
    let mut pk = [0u8; PK_LEN];
    pk[0..16].copy_from_slice(&pk_seed);
    pk[16..32].copy_from_slice(&pk_root);

    let mut sk = [0u8; SK_LEN];
    sk[0..16].copy_from_slice(&sk_seed);
    sk[16..32].copy_from_slice(&sk_prf);
    sk[32..48].copy_from_slice(&pk_seed);
    sk[48..64].copy_from_slice(&pk_root);

    sk_seed.zeroize();
    sk_prf.zeroize();

    Keypair {
        pk: PublicKey(pk),
        sk: SecretKey(sk),
    }
}

/// FIPS 205 Algorithm 20: `slh_verify_internal`.
pub fn verify_internal(msg_prime: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let pk_seed: [u8; N] = pk[0..16].try_into().unwrap();
    let pk_root: [u8; N] = pk[16..32].try_into().unwrap();
    let r: [u8; N] = sig[0..16].try_into().unwrap();
    let fors_len = K * (1 + A) * N;
    let sig_fors = &sig[16..16 + fors_len];
    let sig_ht = &sig[16 + fors_len..];

    let digest = h_msg(&r, &pk_seed, &pk_root, msg_prime);
    let md = &digest[0..21];
    let mut idx_tree: u64 = 0;
    for &b in &digest[21..28] {
        idx_tree = (idx_tree << 8) | b as u64;
    }
    idx_tree &= (1u64 << 54) - 1;
    let mut idx_leaf = (((digest[28] as u32) << 8) | digest[29] as u32) & 0x1ff;

    let mut node = fors_pk_from_sig(sig_fors, md, &pk_seed, idx_tree, idx_leaf);
    let xmss_size = (LEN + HP) * N;
    for layer in 0..D {
        let sig_xmss = &sig_ht[layer * xmss_size..(layer + 1) * xmss_size];
        node = xmss_pk_from_sig(idx_leaf, sig_xmss, &node, &pk_seed, layer as u8, idx_tree);
        idx_leaf = (idx_tree & 0x1ff) as u32;
        idx_tree >>= 9;
    }

    bool::from(node.ct_eq(&pk_root))
}

/// FIPS 205 Algorithm 24: pure external `slh_verify` with empty context (`0x00 || 0x00 || M`).
pub fn verify_external(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    verify_external_with_context(msg, sig, pk, &[])
}

/// FIPS 205 Algorithm 24: pure external `slh_verify` with explicit context.
pub fn verify_external_with_context(msg: &[u8], sig: &[u8], pk: &[u8], ctx: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let mut msg_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
    msg_prime.push(0x00);
    msg_prime.push(ctx.len() as u8);
    msg_prime.extend_from_slice(ctx);
    msg_prime.extend_from_slice(msg);
    verify_internal(&msg_prime, sig, pk)
}

/// Pure external FIPS 205 hedged signing (empty context, OS CSPRNG `opt_rand`) with mandatory
/// verify-before-export. Hedged mode is the FIPS 205 Section 10.2.1 default.
pub fn sign_external(msg: &[u8], sk: &SecretKey) -> Result<Vec<u8>, CryptoError> {
    let mut opt_rand = [0u8; N];
    getrandom::getrandom(&mut opt_rand).map_err(|_| CryptoError::RngFailed)?;
    let res = sign_external_with_opt_rand(msg, sk, Some(opt_rand));
    opt_rand.zeroize();
    res
}

/// Pure external FIPS 205 deterministic signing (empty context, `opt_rand = pkSeed`).
/// Retained for reproducible KAT and golden-vector verification.
pub fn sign_external_deterministic(msg: &[u8], sk: &SecretKey) -> Result<Vec<u8>, CryptoError> {
    sign_external_with_opt_rand(msg, sk, None)
}

/// Pure external FIPS 205 signing with optional hedged randomness and mandatory verify-before-export.
pub fn sign_external_with_opt_rand(
    msg: &[u8],
    sk: &SecretKey,
    opt_rand: Option<[u8; N]>,
) -> Result<Vec<u8>, CryptoError> {
    sign_external_with_context_and_opt_rand(msg, sk, &[], opt_rand)
}

/// Pure external FIPS 205 signing with explicit context and optional hedged randomness.
pub fn sign_external_with_context_and_opt_rand(
    msg: &[u8],
    sk: &SecretKey,
    ctx: &[u8],
    opt_rand: Option<[u8; N]>,
) -> Result<Vec<u8>, CryptoError> {
    if ctx.len() > 255 {
        return Err(CryptoError::InvalidContextLength);
    }
    let mut msg_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
    msg_prime.push(0x00);
    msg_prime.push(ctx.len() as u8);
    msg_prime.extend_from_slice(ctx);
    msg_prime.extend_from_slice(msg);
    sign_internal_with_opt_rand(&msg_prime, sk, opt_rand)
}

/// FIPS 205 Algorithm 19: `slh_sign_internal` with optional hedged randomness and mandatory
/// verify-before-export. Zeroizes all local secret key and randomness buffers before returning.
pub fn sign_internal_with_opt_rand(
    msg_prime: &[u8],
    sk: &SecretKey,
    opt_rand: Option<[u8; N]>,
) -> Result<Vec<u8>, CryptoError> {
    let sk_bytes = sk.as_bytes();
    let mut sk_seed: [u8; N] = sk_bytes[0..16].try_into().unwrap();
    let mut sk_prf: [u8; N] = sk_bytes[16..32].try_into().unwrap();
    let pk_seed: [u8; N] = sk_bytes[32..48].try_into().unwrap();
    let pk_root: [u8; N] = sk_bytes[48..64].try_into().unwrap();

    let mut rand_val = opt_rand.unwrap_or(pk_seed);
    let r = prf_msg(&sk_prf, &rand_val, msg_prime);
    sk_prf.zeroize();
    rand_val.zeroize();

    let digest = h_msg(&r, &pk_seed, &pk_root, msg_prime);
    let md = &digest[0..21];
    let mut idx_tree: u64 = 0;
    for &b in &digest[21..28] {
        idx_tree = (idx_tree << 8) | b as u64;
    }
    idx_tree &= (1u64 << 54) - 1;
    let mut idx_leaf = (((digest[28] as u32) << 8) | digest[29] as u32) & 0x1ff;

    let (sig_fors, pk_fors) = fors_sign_and_pk(md, &sk_seed, &pk_seed, idx_tree, idx_leaf);
    let mut sig = vec![0u8; SIG_LEN];
    sig[0..16].copy_from_slice(&r);
    sig[16..16 + sig_fors.len()].copy_from_slice(&sig_fors);

    let mut cur = pk_fors;
    let xmss_size = (LEN + HP) * N;
    let mut off = 16 + sig_fors.len();
    for layer in 0..D {
        let (sig_xmss, root) =
            xmss_sign_and_root(&cur, &sk_seed, idx_leaf, &pk_seed, layer as u8, idx_tree);
        sig[off..off + xmss_size].copy_from_slice(&sig_xmss);
        off += xmss_size;
        cur = root;
        idx_leaf = (idx_tree & 0x1ff) as u32;
        idx_tree >>= 9;
    }
    sk_seed.zeroize();

    // Mandatory verify-before-export fault check (W03 / W06).
    let pk = sk.public_key();
    if !verify_internal(msg_prime, &sig, pk.as_bytes()) {
        sig.zeroize();
        return Err(CryptoError::SelfVerificationFailed);
    }

    Ok(sig)
}

/// Explicit verify-before-export helper for fault-injection testing and signer boundaries.
pub fn verify_before_export(msg: &[u8], sig: &[u8], pk: &PublicKey) -> Result<(), CryptoError> {
    if verify_external(msg, sig, pk.as_bytes()) {
        Ok(())
    } else {
        Err(CryptoError::SelfVerificationFailed)
    }
}
