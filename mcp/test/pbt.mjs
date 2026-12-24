/**
 * Zero-dependency, deterministic seeded Property-Based Testing (PBT) harness.
 * Uses xoshiro128** seeded via SplitMix32 for reproducible pseudo-random streams.
 * Configure via BLACKSMITH_PBT_SEED and BLACKSMITH_PBT_RUNS.
 */

export const DEFAULT_PBT_SEED = 0x5eed1a6e;
export const DEFAULT_PBT_RUNS = 200;

function fnv1a32(str, init = 0x811c9dc5) {
  let h = init >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function parseSeed(raw) {
  if (raw == null || raw === '') return DEFAULT_PBT_SEED;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw >>> 0;
  const s = String(raw).trim();
  if (/^0x[0-9a-fA-F]+$/.test(s)) return Number(BigInt(s) & 0xffffffffn) >>> 0;
  if (/^-?\d+$/.test(s)) return Number(BigInt.asUintN(32, BigInt(s))) >>> 0;
  return fnv1a32(s);
}

export function resolvePbtConfig(opts = {}) {
  const seed =
    opts.seed !== undefined
      ? parseSeed(opts.seed)
      : parseSeed(process.env.BLACKSMITH_PBT_SEED);
  const envRuns = process.env.BLACKSMITH_PBT_RUNS;
  let runs = opts.runs != null ? Number(opts.runs) : DEFAULT_PBT_RUNS;
  if (envRuns != null && envRuns !== '') {
    const parsed = Number(envRuns);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      throw new Error(`Invalid BLACKSMITH_PBT_RUNS="${envRuns}" (expected positive integer).`);
    }
    runs = parsed;
  }
  return { seed, runs };
}

export function deriveSeed(baseSeed, label) {
  return fnv1a32(String(label || ''), (baseSeed ^ 0x9e3779b9) >>> 0);
}

function splitmix32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x9e3779b9) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1) >>> 0;
    t ^= (t + Math.imul(t ^ (t >>> 7), t | 61)) >>> 0;
    return ((t ^ (t >>> 14)) >>> 0);
  };
}

function rotl32(x, k) {
  return ((x << k) | (x >>> (32 - k))) >>> 0;
}

/**
 * Deterministic xoshiro128** PRNG with generators for integers, BigInts, hex, addresses, and subsets.
 */
export function createPrng(seed = DEFAULT_PBT_SEED) {
  const normalizedSeed = parseSeed(seed);
  const sm = splitmix32(normalizedSeed);
  let s0 = sm();
  let s1 = sm();
  let s2 = sm();
  let s3 = sm();
  if ((s0 | s1 | s2 | s3) === 0) s0 = 1;

  function nextU32() {
    const result = Math.imul(rotl32(Math.imul(s1, 5) >>> 0, 7), 9) >>> 0;
    const t = (s1 << 9) >>> 0;
    s2 ^= s0;
    s3 ^= s1;
    s1 ^= s2;
    s0 ^= s3;
    s2 ^= t;
    s3 = rotl32(s3, 11);
    return result;
  }

  function nextFloat() {
    return nextU32() / 0x100000000;
  }

  function bool(prob = 0.5) {
    return nextFloat() < prob;
  }

  function int(min, max) {
    if (!Number.isInteger(min) || !Number.isInteger(max) || max < min) {
      throw new Error(`pbt.int: invalid range [${min}, ${max}]`);
    }
    if (min === max) return min;
    const span = max - min + 1;
    if (span <= 0x100000000) {
      const limit = Math.floor(0x100000000 / span) * span;
      let r = nextU32();
      while (r >= limit) r = nextU32();
      return min + (r % span);
    }
    return min + Math.floor(nextFloat() * span);
  }

  function bigint(min, max) {
    const lo = BigInt(min);
    const hi = BigInt(max);
    if (hi < lo) throw new Error(`pbt.bigint: invalid range [${lo}, ${hi}]`);
    if (lo === hi) return lo;
    const span = hi - lo + 1n;
    const bitLen = span.toString(2).length;
    const words = Math.ceil(bitLen / 32);
    const totalBits = BigInt(words * 32);
    const mask = (1n << BigInt(bitLen)) - 1n;
    void totalBits;
    // Rejection sample to keep distribution uniform across [lo, hi].
    for (;;) {
      let acc = 0n;
      for (let i = 0; i < words; i++) {
        acc = (acc << 32n) | BigInt(nextU32());
      }
      acc &= mask;
      if (acc < span) return lo + acc;
    }
  }

  function pick(items) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new Error('pbt.pick: requires a non-empty array');
    }
    return items[int(0, items.length - 1)];
  }

  function shuffle(items) {
    const out = items.slice();
    for (let i = out.length - 1; i > 0; i--) {
      const j = int(0, i);
      const tmp = out[i];
      out[i] = out[j];
      out[j] = tmp;
    }
    return out;
  }

  function subset(items, { min = 0, max = items.length } = {}) {
    const hi = Math.min(items.length, max);
    const lo = Math.max(0, Math.min(min, hi));
    const count = int(lo, hi);
    const idxs = shuffle(items.map((_, i) => i)).slice(0, count).sort((a, b) => a - b);
    return idxs.map((i) => items[i]);
  }

  function bytes(byteLength) {
    const buf = Buffer.allocUnsafe(byteLength);
    let i = 0;
    while (i < byteLength) {
      const w = nextU32();
      if (i < byteLength) buf[i++] = w & 0xff;
      if (i < byteLength) buf[i++] = (w >>> 8) & 0xff;
      if (i < byteLength) buf[i++] = (w >>> 16) & 0xff;
      if (i < byteLength) buf[i++] = (w >>> 24) & 0xff;
    }
    return buf;
  }

  function hex(byteLength) {
    return '0x' + bytes(byteLength).toString('hex');
  }

  function address() {
    return hex(20);
  }

  function selector() {
    return hex(4);
  }

  return {
    seed: normalizedSeed,
    nextU32,
    nextFloat,
    bool,
    int,
    bigint,
    pick,
    shuffle,
    subset,
    bytes,
    hex,
    address,
    selector,
  };
}

export function formatSample(value) {
  try {
    return JSON.stringify(
      value,
      (_k, v) => (typeof v === 'bigint' ? `${v.toString()}n` : v),
      2,
    );
  } catch {
    return String(value);
  }
}

/**
 * Run a deterministic property check over `runs` generated samples.
 * Prints exact seed, iteration, and counterexample on failure for reproduction.
 */
export function forAll(name, generate, predicate, opts = {}) {
  const { seed, runs } = resolvePbtConfig(opts);
  const subSeed = deriveSeed(seed, name);
  const rng = createPrng(subSeed);

  for (let i = 0; i < runs; i++) {
    const sample = generate(rng, i);
    try {
      const res = predicate(sample, rng, i);
      if (res === false) {
        throw new Error('Property predicate returned false.');
      }
    } catch (err) {
      const seedHex = '0x' + seed.toString(16).padStart(8, '0');
      const detail = err && err.message ? err.message : String(err);
      const wrapped = new Error(
        `PBT FAILED [${name}] at iteration ${i + 1}/${runs} (seed=${seed} / ${seedHex}, subSeed=0x${subSeed.toString(16).padStart(8, '0')})\n` +
          `Reproduce: BLACKSMITH_PBT_SEED=${seedHex} BLACKSMITH_PBT_RUNS=${runs} node --test mcp/test/phase6-pbt.test.mjs\n` +
          `Reason: ${detail}\n` +
          `Counterexample:\n${formatSample(sample)}`,
        { cause: err },
      );
      throw wrapped;
    }
  }

  return { seed, subSeed, runs };
}
