/**
 * W15–W17 Hash-Anchored PQ-Safe Release Bootstrap (TUF-style manifest).
 *
 * Generates and verifies a deterministic, hash-anchored release manifest covering:
 * - onchain-ui/dist/index.html (with EIP-170 chunk ceiling <= 16 and EIP-3541 0xEF guard)
 * - contracts-pq/ sources, foundry.toml, and compiled bytecode artifacts (when present)
 * - pq-protocol/ golden vectors
 * - signer/ Cargo workspace manifest & lockfile
 *
 * Authenticity is anchored via:
 * 1. Canonical SHA-256 manifest digest (domain-separated with "BKREL001") for out-of-band hash anchoring
 * 2. Optional/threshold FIPS 205 pure external SLH-DSA-SHA2-128s signatures (verify-before-export)
 * 3. TUF-style monotonic version (anti-rollback) and UTC expiration (anti-freeze) checks
 */

import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { keccak256 } from '../mcp/eth-crypto.mjs';
import {
  PAGE_BYTES,
  PAGE_CHUNKS,
  PAGE_KECCAK,
  VERSION_HOST,
} from '../onchain-ui/host-pin.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../pq-protocol/manifest.mjs';
import {
  slhKeygen,
  slhSignExternal,
  slhVerifyExternal,
} from '../pq-protocol/test/slh-dsa-ref.mjs';

export const RELEASE_SCHEMA = 'blacksmith-pq-release/v1';
export const RELEASE_DOMAIN = 'BKREL001';
export const MAX_FREEZE_CHUNKS = 16;
export const EIP170_CHUNK_BYTES = 24576;

export const DEFAULT_DISTRIBUTION_ROUTES = Object.freeze([
  'git+tag://github.com/eevisceral/blacksmith-wallet',
  `web3://${VERSION_HOST}:1`,
]);

const INVENTORY_SPECS = Object.freeze([
  { path: 'onchain-ui/dist/index.html', category: 'freeze-ui', required: true },
  { path: 'onchain-ui/host-pin.mjs', category: 'freeze-ui', required: true },
  { path: 'contracts-pq/foundry.toml', category: 'contracts-pq', required: true },
  { path: 'contracts-pq/src/ISLHDSAVerifier.sol', category: 'contracts-pq', required: true },
  { path: 'contracts-pq/src/SLHDSASHA2128sSimple.sol', category: 'contracts-pq', required: true },
  { path: 'contracts-pq/src/SLHDSASHA2128sOpt.sol', category: 'contracts-pq', required: true },
  { path: 'contracts-pq/src/PQVault.sol', category: 'contracts-pq', required: true },
  { path: 'contracts-pq/src/PQVaultFactory.sol', category: 'contracts-pq', required: true },
  { path: 'contracts-pq/script/DeployPQ.s.sol', category: 'contracts-pq', required: true },
  { path: 'pq-protocol/vectors/canonical-v1.json', category: 'pq-vectors', required: true },
  { path: 'pq-protocol/vectors/verifier-vectors-v1.json', category: 'pq-vectors', required: true },
  { path: 'pq-protocol/vectors/vault-signed-v1.json', category: 'pq-vectors', required: true },
  { path: 'signer/Cargo.toml', category: 'signer-workspace', required: true },
  { path: 'signer/Cargo.lock', category: 'signer-workspace', required: true },
]);

const COMPILED_CONTRACT_ARTIFACTS = Object.freeze([
  {
    name: 'SLHDSASHA2128sSimple',
    path: 'contracts-pq/out/SLHDSASHA2128sSimple.sol/SLHDSASHA2128sSimple.json',
  },
  {
    name: 'SLHDSASHA2128sOpt',
    path: 'contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json',
  },
  {
    name: 'PQVault',
    path: 'contracts-pq/out/PQVault.sol/PQVault.json',
  },
  {
    name: 'PQVaultFactory',
    path: 'contracts-pq/out/PQVaultFactory.sol/PQVaultFactory.json',
  },
]);

function sha256Hex(buf) {
  return '0x' + createHash('sha256').update(buf).digest('hex');
}

function hexToBytes(hex, expectedLen = null) {
  const s = String(hex || '').replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]*$/.test(s) || s.length % 2 !== 0) {
    throw new Error('invalid hex string');
  }
  const out = new Uint8Array(Buffer.from(s, 'hex'));
  if (expectedLen !== null && out.length !== expectedLen) {
    throw new Error(`expected ${expectedLen} bytes, got ${out.length}`);
  }
  return out;
}

function bytesToHex(bytes) {
  return '0x' + Buffer.from(bytes).toString('hex');
}

/**
 * Deterministic canonical JSON (recursively sorted object keys, no whitespace).
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') +
    '}'
  );
}

/**
 * Domain-separated SHA-256 digest of the canonical manifest payload.
 */
export function computeManifestDigest(payload) {
  const canon = Buffer.from(canonicalJson(payload), 'utf8');
  return sha256Hex(Buffer.concat([Buffer.from(RELEASE_DOMAIN, 'ascii'), canon]));
}

/**
 * 40-byte message signed by SLH-DSA-SHA2-128s root keys:
 *   "BKREL001" (8B) || sha256(BKREL001 || canonicalJson(payload)) (32B)
 */
export function manifestSigningMessage(manifestDigest) {
  const digestBytes = hexToBytes(manifestDigest, 32);
  const out = new Uint8Array(8 + 32);
  out.set(Buffer.from(RELEASE_DOMAIN, 'ascii'), 0);
  out.set(digestBytes, 8);
  return out;
}

/**
 * Inspect onchain-ui/dist/index.html against EIP-170 chunk ceiling and EIP-3541 0xEF guard.
 */
export function inspectFreezeDist(repoRoot) {
  const distPath = join(repoRoot, 'onchain-ui/dist/index.html');
  const raw = readFileSync(distPath);
  const pageBytes = raw.length;
  const pageChunks = Math.ceil(pageBytes / EIP170_CHUNK_BYTES);
  const pageKeccak = keccak256(raw).toLowerCase();

  let eip3541Clean = true;
  for (let i = 0; i < pageChunks; i++) {
    if (raw[i * EIP170_CHUNK_BYTES] === 0xef) {
      eip3541Clean = false;
      break;
    }
  }

  return {
    versionHost: VERSION_HOST,
    pageKeccak,
    pinnedPageKeccak: PAGE_KECCAK.toLowerCase(),
    pageBytes,
    pinnedPageBytes: PAGE_BYTES,
    pageChunks,
    pinnedPageChunks: PAGE_CHUNKS,
    maxChunks: MAX_FREEZE_CHUNKS,
    eip3541Clean,
  };
}

/**
 * Collect SHA-256 inventory of all release artifacts under repoRoot.
 */
export function collectReleaseArtifacts(repoRoot) {
  const artifacts = {};
  for (const spec of INVENTORY_SPECS) {
    const abs = join(repoRoot, spec.path);
    if (!existsSync(abs)) {
      if (spec.required) {
        throw new Error(`missing required release artifact: ${spec.path}`);
      }
      continue;
    }
    const buf = readFileSync(abs);
    artifacts[spec.path] = {
      category: spec.category,
      bytes: buf.length,
      sha256: sha256Hex(buf),
    };
  }

  const compiledContracts = {};
  for (const item of COMPILED_CONTRACT_ARTIFACTS) {
    const abs = join(repoRoot, item.path);
    if (!existsSync(abs) || !statSync(abs).isFile()) continue;
    const parsed = JSON.parse(readFileSync(abs, 'utf8'));
    const initObj = String(parsed?.bytecode?.object || '').replace(/^0x/i, '');
    const depObj = String(parsed?.deployedBytecode?.object || '').replace(/^0x/i, '');
    if (!initObj || !depObj) continue;
    compiledContracts[item.name] = {
      artifactPath: item.path,
      initcodeBytes: initObj.length / 2,
      initcodeSha256: sha256Hex(Buffer.from(initObj, 'hex')),
      deployedBytecodeBytes: depObj.length / 2,
      deployedBytecodeSha256: sha256Hex(Buffer.from(depObj, 'hex')),
      deployedCodeKeccak256: keccak256(Buffer.from(depObj, 'hex')).toLowerCase(),
    };
  }

  return { artifacts, compiledContracts };
}

/**
 * Build an unsigned TUF-style hash-anchored release manifest.
 */
export function buildReleaseManifest(repoRoot, opts = {}) {
  const version = Number.isInteger(opts.version) && opts.version >= 1 ? opts.version : 1;
  const now = opts.now ? new Date(opts.now) : new Date();
  const expires =
    opts.expires ||
    new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const rootKeyIds = Array.isArray(opts.rootKeyIds) ? [...opts.rootKeyIds].sort() : [];
  const threshold = opts.threshold === undefined ? rootKeyIds.length || 1 : opts.threshold;
  if (!Number.isSafeInteger(threshold) || threshold < 1 || new Set(rootKeyIds).size !== rootKeyIds.length ||
      ((rootKeyIds.length || opts.threshold !== undefined) && threshold > rootKeyIds.length)) {
    throw new Error('Invalid release threshold or duplicate root key');
  }
  const distributionRoutes = Array.isArray(opts.distributionRoutes) && opts.distributionRoutes.length >= 2
    ? [...opts.distributionRoutes]
    : [...DEFAULT_DISTRIBUTION_ROUTES];

  const freeze = inspectFreezeDist(repoRoot);
  if (freeze.pageChunks > MAX_FREEZE_CHUNKS) {
    throw new Error(`freeze chunk count ${freeze.pageChunks} exceeds EIP-170 ceiling ${MAX_FREEZE_CHUNKS}`);
  }
  if (!freeze.eip3541Clean) {
    throw new Error('freeze dist contains EIP-3541 0xEF chunk prefix');
  }

  const { artifacts, compiledContracts } = collectReleaseArtifacts(repoRoot);

  const payload = {
    schema: RELEASE_SCHEMA,
    profileId: FIRST_RELEASE_PROFILE_ID,
    tuf: {
      specVersion: '1.0',
      role: 'targets',
      version,
      expires,
      rootAnchor: {
        algorithm: 'SLH-DSA-SHA2-128s',
        domain: RELEASE_DOMAIN,
        threshold,
        rootKeyIds,
      },
      distributionRoutes,
    },
    freeze: {
      versionHost: freeze.versionHost,
      pageKeccak: freeze.pageKeccak,
      pageBytes: freeze.pageBytes,
      pageChunks: freeze.pageChunks,
      maxChunks: MAX_FREEZE_CHUNKS,
      eip3541Clean: freeze.eip3541Clean,
    },
    artifacts,
    compiledContracts,
  };

  const manifestDigest = computeManifestDigest(payload);
  return {
    payload,
    manifestDigest,
    signatures: [],
  };
}

/**
 * Derive a deterministic keyId (0x + first 16 bytes of SHA-256(pk)).
 */
export function rootKeyId(publicKeyBytes) {
  const pk = publicKeyBytes instanceof Uint8Array ? publicKeyBytes : hexToBytes(publicKeyBytes, 32);
  return '0x' + createHash('sha256').update(pk).digest('hex').slice(0, 32);
}

/**
 * Offline SLH-DSA-SHA2-128s release root ceremony key generation.
 * Uses OS CSPRNG (`randomBytes(48)`) unless an explicit 48-byte `seed` is passed for deterministic tests.
 */
export function generateReleaseRootKey(opts = {}) {
  const seed =
    opts.seed instanceof Uint8Array
      ? opts.seed
      : typeof opts.seed === 'string'
        ? hexToBytes(opts.seed, 48)
        : new Uint8Array(randomBytes(48));
  if (seed.length !== 48) {
    throw new Error(`SLH-DSA-SHA2-128s root seed must be 48 bytes, got ${seed.length}`);
  }
  const { pk, sk } = slhKeygen(seed);
  const keyId = rootKeyId(pk);
  return {
    keyId,
    algorithm: 'SLH-DSA-SHA2-128s',
    publicKey: bytesToHex(pk),
    secretKey: bytesToHex(sk),
    publicBundle: {
      keyId,
      algorithm: 'SLH-DSA-SHA2-128s',
      publicKey: bytesToHex(pk),
    },
  };
}

/**
 * Sign a release manifest with one or more SLH-DSA-SHA2-128s root keys.
 * Enforces verify-before-export on every signature before returning.
 *
 * @param {object} manifest - output of buildReleaseManifest
 * @param {Array<{ keyId?: string, publicKey: Uint8Array|string, secretKey: Uint8Array|string }>} rootKeys
 */
export function signReleaseManifest(manifest, rootKeys) {
  if (!manifest?.payload || !manifest?.manifestDigest) {
    throw new Error('invalid manifest object');
  }
  const recomputed = computeManifestDigest(manifest.payload);
  if (recomputed !== manifest.manifestDigest) {
    throw new Error('manifestDigest does not match canonical payload');
  }
  if (!Array.isArray(rootKeys) || rootKeys.length === 0) {
    throw new Error('at least one root key is required to sign');
  }

  const msg = manifestSigningMessage(manifest.manifestDigest);
  const signatures = [];

  for (const key of rootKeys) {
    const pk = key.publicKey instanceof Uint8Array ? key.publicKey : hexToBytes(key.publicKey, 32);
    const sk = key.secretKey instanceof Uint8Array ? key.secretKey : hexToBytes(key.secretKey, 64);
    const kid = key.keyId || rootKeyId(pk);

    const sig = slhSignExternal(msg, sk);
    // Verify-before-export fault check
    if (!slhVerifyExternal(msg, sig, pk)) {
      throw new Error(`verify-before-export failed for root key ${kid}`);
    }
    signatures.push({
      keyId: kid,
      algorithm: 'SLH-DSA-SHA2-128s',
      publicKey: bytesToHex(pk),
      signature: bytesToHex(sig),
    });
  }

  return {
    payload: manifest.payload,
    manifestDigest: manifest.manifestDigest,
    signatures,
  };
}

/**
 * Verify a TUF-style hash-anchored release manifest against disk artifacts,
 * anti-rollback / expiry bounds, optional hash anchor, and optional SLH-DSA-SHA2-128s root keys.
 */
export function verifyReleaseManifest(manifest, repoRoot, opts = {}) {
  const errors = [];
  const fail = (msg) => {
    errors.push(msg);
  };

  if (!manifest || typeof manifest !== 'object' || !manifest.payload) {
    return { ok: false, errors: ['manifest missing payload'] };
  }

  const { payload } = manifest;
  if (payload.schema !== RELEASE_SCHEMA) {
    fail(`unsupported schema: ${payload.schema}`);
  }

  // 1. Canonical digest & optional out-of-band hash anchor
  const recomputedDigest = computeManifestDigest(payload);
  if (recomputedDigest !== manifest.manifestDigest) {
    fail(`manifestDigest mismatch: expected ${recomputedDigest}, got ${manifest.manifestDigest}`);
  }
  if (opts.expectedManifestDigest) {
    const want = String(opts.expectedManifestDigest).toLowerCase();
    if (recomputedDigest.toLowerCase() !== want) {
      fail(`hash anchor mismatch: expected ${want}, got ${recomputedDigest}`);
    }
  }

  // 2. TUF anti-rollback and expiry checks
  const tuf = payload.tuf || {};
  const minVersion = Number.isInteger(opts.minVersion) ? opts.minVersion : 1;
  if (!Number.isInteger(tuf.version) || tuf.version < minVersion) {
    fail(`TUF rollback detected: version ${tuf.version} < minVersion ${minVersion}`);
  }
  const nowMs = opts.now ? Date.parse(opts.now) : Date.now();
  const expiresMs = Date.parse(tuf.expires);
  if (!Number.isFinite(expiresMs)) {
    fail(`invalid TUF expires timestamp: ${tuf.expires}`);
  } else if (nowMs > expiresMs) {
    fail(`TUF manifest expired at ${tuf.expires}`);
  }
  if (!Array.isArray(tuf.distributionRoutes) || tuf.distributionRoutes.length < 2) {
    fail('TUF manifest must declare at least 2 independent distribution routes');
  }

  // 3. Freeze invariants
  const freeze = payload.freeze || {};
  if (!Number.isInteger(freeze.pageChunks) || freeze.pageChunks > MAX_FREEZE_CHUNKS) {
    fail(`freeze pageChunks ${freeze.pageChunks} exceeds max ${MAX_FREEZE_CHUNKS}`);
  }
  if (freeze.eip3541Clean !== true) {
    fail('freeze eip3541Clean must be true');
  }

  // 4. Verify on-disk artifact SHA-256 inventory
  const artifacts = payload.artifacts || {};
  const artifactPaths = Object.keys(artifacts);
  if (artifactPaths.length === 0) {
    fail('manifest artifacts inventory is empty');
  }

  const resolvedRoot = resolve(repoRoot);
  const safePath = (rel) => {
    const abs = resolve(resolvedRoot, String(rel || ''));
    return abs.startsWith(resolvedRoot + sep) ? abs : null;
  };

  let verifiedArtifacts = 0;
  for (const relPath of artifactPaths) {
    const entry = artifacts[relPath];
    const abs = safePath(relPath);
    if (!abs) {
      fail(`artifact path escapes repository root: ${relPath}`);
      continue;
    }
    if (!existsSync(abs)) {
      fail(`missing artifact on disk: ${relPath}`);
      continue;
    }
    const buf = readFileSync(abs);
    if (buf.length !== entry.bytes) {
      fail(`byte length mismatch for ${relPath}: expected ${entry.bytes}, got ${buf.length}`);
      continue;
    }
    const actualSha = sha256Hex(buf);
    if (actualSha !== entry.sha256) {
      fail(`SHA-256 mismatch for ${relPath}: expected ${entry.sha256}, got ${actualSha}`);
      continue;
    }
    verifiedArtifacts += 1;
  }

  // Verify freeze dist keccak matches disk
  if (existsSync(join(repoRoot, 'onchain-ui/dist/index.html'))) {
    const liveFreeze = inspectFreezeDist(repoRoot);
    if (liveFreeze.pageKeccak !== freeze.pageKeccak) {
      fail(`freeze pageKeccak mismatch: expected ${freeze.pageKeccak}, got ${liveFreeze.pageKeccak}`);
    }
    if (liveFreeze.pageChunks !== freeze.pageChunks) {
      fail(`freeze pageChunks mismatch: expected ${freeze.pageChunks}, got ${liveFreeze.pageChunks}`);
    }
    if (!liveFreeze.eip3541Clean) {
      fail('on-disk freeze violates EIP-3541 0xEF chunk prefix');
    }
  }

  // Verify compiled contract bytecode digests if recorded in manifest and present on disk
  const compiled = payload.compiledContracts || {};
  for (const [name, entry] of Object.entries(compiled)) {
    const abs = safePath(entry.artifactPath);
    if (!abs) {
      fail(`compiled contract path escapes repository root: ${entry.artifactPath}`);
      continue;
    }
    if (!existsSync(abs)) {
      if (opts.requireCompiledArtifacts) {
        fail(`missing compiled contract artifact on disk: ${entry.artifactPath}`);
      }
      continue;
    }
    const parsed = JSON.parse(readFileSync(abs, 'utf8'));
    const initObj = String(parsed?.bytecode?.object || '').replace(/^0x/i, '');
    const depObj = String(parsed?.deployedBytecode?.object || '').replace(/^0x/i, '');
    const actualInitSha = sha256Hex(Buffer.from(initObj, 'hex'));
    const actualDepSha = sha256Hex(Buffer.from(depObj, 'hex'));
    if (actualInitSha !== entry.initcodeSha256) {
      fail(`initcode SHA-256 mismatch for ${name}`);
    }
    if (actualDepSha !== entry.deployedBytecodeSha256) {
      fail(`deployedBytecode SHA-256 mismatch for ${name}`);
    }
  }

  // 5. Verify SLH-DSA-SHA2-128s threshold signatures when trustedRootKeys or requireSignatures is set
  let verifiedSignatures = 0;
  const trustedRootKeys = opts.trustedRootKeys || null;
  if (trustedRootKeys || opts.requireSignatures || opts.trustedThreshold !== undefined) {
    const trustedMap = new Map();
    if (Array.isArray(trustedRootKeys)) {
      for (const k of trustedRootKeys) {
        const pkBytes = k.publicKey instanceof Uint8Array ? k.publicKey : hexToBytes(k.publicKey, 32);
        const kid = rootKeyId(pkBytes);
        if (pkBytes.length !== 32 || (k.keyId !== undefined && k.keyId !== kid) || trustedMap.has(kid)) {
          fail('Invalid or duplicate trusted release root');
          continue;
        }
        trustedMap.set(kid, pkBytes);
      }
    }
    // The verifier chooses the quorum, never the incoming manifest.
    const threshold = opts.trustedThreshold === undefined ? trustedMap.size : opts.trustedThreshold;
    const anchor = tuf?.rootAnchor;
    if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > trustedMap.size ||
        anchor?.threshold !== threshold || !Array.isArray(anchor?.rootKeyIds) ||
        JSON.stringify([...anchor.rootKeyIds].sort()) !== JSON.stringify([...trustedMap.keys()].sort())) {
      fail('Release threshold or root IDs do not match trusted policy');
    }
    const seenKeyIds = new Set();
    const msg = manifestSigningMessage(recomputedDigest);
    const sigs = Array.isArray(manifest.signatures) ? manifest.signatures : [];

    for (const s of sigs) {
      if (!s || s.algorithm !== 'SLH-DSA-SHA2-128s') {
        fail(`unsupported signature algorithm: ${s?.algorithm}`);
        continue;
      }
      if (seenKeyIds.has(s.keyId)) {
        fail(`duplicate signature for keyId ${s.keyId}`);
        continue;
      }
      const trustedPk = trustedMap.get(s.keyId);
      if (!trustedPk) {
        fail(`untrusted root keyId: ${s.keyId}`);
        continue;
      }
      let sigBytes;
      try {
        sigBytes = hexToBytes(s.signature, 7856);
      } catch (e) {
        fail(`malformed signature for ${s.keyId}: ${e.message}`);
        continue;
      }
      if (!slhVerifyExternal(msg, sigBytes, trustedPk)) {
        fail(`invalid SLH-DSA-SHA2-128s signature for keyId ${s.keyId}`);
        continue;
      }
      seenKeyIds.add(s.keyId);
      verifiedSignatures += 1;
    }

    if (verifiedSignatures < threshold) {
      fail(`insufficient valid PQ root signatures: got ${verifiedSignatures}, need ${threshold}`);
    }
  }

  return {
    ok: errors.length === 0,
    manifestDigest: recomputedDigest,
    verifiedArtifacts,
    verifiedSignatures,
    errors,
  };
}

/**
 * Verify identical release manifest digest, canonical payload, and signatures across
 * at least 2 independent distribution mirrors (W15–W17 dual-mirror quorum).
 *
 * @param {Array<{ mirrorId: string, url?: string, manifest: object }>} mirrors
 * @param {string} repoRoot
 * @param {object} opts - passed through to verifyReleaseManifest
 */
export function verifyDualMirrorQuorum(mirrors, repoRoot, opts = {}) {
  const errors = [];
  if (!Array.isArray(mirrors) || mirrors.length < 2) {
    return {
      ok: false,
      mirrorCount: Array.isArray(mirrors) ? mirrors.length : 0,
      agreedDigest: null,
      verifiedSignatures: 0,
      errors: ['dual-mirror quorum requires at least 2 independent mirror sources'],
    };
  }

  const seenIds = new Set();
  const seenUrls = new Set();
  let referenceDigest = null;
  let referencePayloadCanon = null;
  let referenceSigFingerprint = null;
  let verifiedSignatures = 0;

  for (const entry of mirrors) {
    const id = String(entry?.mirrorId || '').trim();
    if (!id) {
      errors.push('mirror entry missing mirrorId');
      continue;
    }
    if (seenIds.has(id)) {
      errors.push(`duplicate mirrorId: ${id}`);
      continue;
    }
    seenIds.add(id);

    if (entry.url) {
      const normUrl = String(entry.url).trim();
      if (seenUrls.has(normUrl)) {
        errors.push(`duplicate mirror url: ${normUrl}`);
        continue;
      }
      seenUrls.add(normUrl);
    }

    const res = verifyReleaseManifest(entry.manifest, repoRoot, opts);
    if (!res.ok) {
      for (const err of res.errors) {
        errors.push(`[${id}] ${err}`);
      }
      continue;
    }

    const canonPayload = canonicalJson(entry.manifest.payload);
    const sigList = Array.isArray(entry.manifest.signatures)
      ? [...entry.manifest.signatures]
          .map((s) => `${s.keyId}:${s.algorithm}:${String(s.signature || '').toLowerCase()}`)
          .sort()
          .join('|')
      : '';

    if (referenceDigest === null) {
      referenceDigest = res.manifestDigest;
      referencePayloadCanon = canonPayload;
      referenceSigFingerprint = sigList;
      verifiedSignatures = res.verifiedSignatures;
    } else {
      if (res.manifestDigest !== referenceDigest) {
        errors.push(
          `mirror divergence on ${id}: manifestDigest ${res.manifestDigest} != ${referenceDigest}`
        );
      }
      if (canonPayload !== referencePayloadCanon) {
        errors.push(`mirror divergence on ${id}: canonical payload mismatch`);
      }
      if (sigList !== referenceSigFingerprint) {
        errors.push(`mirror divergence on ${id}: signature set mismatch`);
      }
    }
  }

  return {
    ok: errors.length === 0 && referenceDigest !== null && seenIds.size >= 2,
    mirrorCount: seenIds.size,
    agreedDigest: errors.length === 0 ? referenceDigest : null,
    verifiedSignatures: errors.length === 0 ? verifiedSignatures : 0,
    errors,
  };
}

/**
 * Load manifests from local paths or HTTP(S) URLs and verify dual-mirror quorum.
 */
export async function fetchAndVerifyDualMirrors(sources, repoRoot, opts = {}) {
  const mirrors = [];
  for (let i = 0; i < sources.length; i++) {
    const src = sources[i];
    const url = typeof src === 'string' ? src : src.url;
    const mirrorId = (typeof src === 'object' && src.mirrorId) || `mirror-${i + 1}`;
    let text;
    if (/^https?:\/\//i.test(url)) {
      const resp = await fetch(url);
      if (!resp.ok) {
        throw new Error(`failed to fetch mirror ${mirrorId} (${url}): HTTP ${resp.status}`);
      }
      text = await resp.text();
    } else {
      text = readFileSync(url.replace(/^file:\/\//i, ''), 'utf8');
    }
    mirrors.push({ mirrorId, url, manifest: JSON.parse(text) });
  }
  return verifyDualMirrorQuorum(mirrors, repoRoot, opts);
}
