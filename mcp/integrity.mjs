/**
 * Supply-chain & SKILL.md integrity manifest pinning for policy.json.sig v2.
 * Computes deterministic SHA-256 hashes of critical mcp/ runtime files,
 * shared onchain-ui/ modules, and repo-root SKILL.md, bound into a canonical
 * Keccak-256 manifestHash signed by the owner keystore. Zero npm dependencies.
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keccak256 } from './eth-crypto.mjs';

export const INTEGRITY_MANIFEST_VERSION = 1;
export const INTEGRITY_DOMAIN = 'blacksmith-integrity-v1\n';
export const POLICY_V2_DOMAIN = 'blacksmith-policy-v2\n';

const DEFAULT_ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const CRITICAL_ONCHAIN_UI_FILES = [
  'onchain-ui/kernel.mjs',
  'onchain-ui/account.mjs',
  'onchain-ui/gas.mjs',
  'onchain-ui/rpc.mjs',
  'onchain-ui/chains.mjs',
  'onchain-ui/dest.mjs',
  'onchain-ui/alchemy.mjs',
  'onchain-ui/util.mjs',
  'onchain-ui/keccak.mjs',
  'onchain-ui/host-pin.mjs',
];

export function defaultRepoRoot() {
  return DEFAULT_ROOT_DIR;
}

function canonicalJson(value) {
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

function normalizeRelPath(relPath) {
  const clean = String(relPath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .trim();
  if (!clean || clean.startsWith('/') || clean.includes('\0')) {
    throw new Error(`integrity: invalid relative path "${relPath}".`);
  }
  const parts = clean.split('/');
  if (parts.some((p) => p === '' || p === '.' || p === '..')) {
    throw new Error(`integrity: path traversal rejected in "${relPath}".`);
  }
  return clean;
}

function safeResolve(rootDir, relPath) {
  const root = resolve(rootDir);
  const norm = normalizeRelPath(relPath);
  const abs = resolve(root, norm);
  const rel = relative(root, abs);
  if (!rel || rel.startsWith('..') || rel.includes(`..${sep}`)) {
    throw new Error(`integrity: resolved path escapes rootDir for "${relPath}".`);
  }
  return { norm, abs };
}

function collectMjsFiles(rootDir, relDir, out) {
  const { abs } = safeResolve(rootDir, relDir);
  if (!existsSync(abs)) return;
  const st = statSync(abs);
  if (!st.isDirectory()) return;
  const entries = readdirSync(abs, { withFileTypes: true });
  for (const entry of entries) {
    const childRel = `${relDir}/${entry.name}`;
    if (entry.isDirectory()) {
      // Exclude test fixtures and node_modules from runtime pin.
      if (entry.name === 'test' || entry.name === 'node_modules' || entry.name.startsWith('.')) {
        continue;
      }
      collectMjsFiles(rootDir, childRel, out);
    } else if (entry.isFile() && entry.name.endsWith('.mjs')) {
      out.push(childRel);
    }
  }
}

/**
 * Discover the deterministic sorted list of critical runtime files under rootDir:
 * repo-root SKILL.md, all mcp/ runtime .mjs modules, and shared onchain-ui/ modules.
 */
export function discoverCriticalFiles(rootDir = defaultRepoRoot()) {
  const root = resolve(rootDir);
  const files = [];

  if (existsSync(join(root, 'SKILL.md'))) {
    files.push('SKILL.md');
  }

  collectMjsFiles(root, 'mcp', files);
  collectMjsFiles(root, 'pq-protocol', files);

  for (const rel of CRITICAL_ONCHAIN_UI_FILES) {
    if (existsSync(join(root, rel))) {
      files.push(rel);
    }
  }

  return [...new Set(files.map(normalizeRelPath))].sort();
}

export function sha256File(absPath) {
  const data = readFileSync(absPath);
  return '0x' + createHash('sha256').update(data).digest('hex');
}

export function computeManifestHash(filesMap) {
  if (!filesMap || typeof filesMap !== 'object' || Array.isArray(filesMap)) {
    throw new Error('integrity: files map must be a JSON object.');
  }
  const normalized = {};
  for (const k of Object.keys(filesMap).sort()) {
    const norm = normalizeRelPath(k);
    const digest = String(filesMap[k] || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(digest)) {
      throw new Error(`integrity: invalid SHA-256 digest for "${norm}".`);
    }
    normalized[norm] = digest;
  }
  return keccak256(Buffer.from(INTEGRITY_DOMAIN + canonicalJson(normalized), 'utf8')).toLowerCase();
}

/**
 * Compute the canonical v2 policy.json.sig envelope hash binding policyHash + manifestHash.
 */
export function policyV2EnvelopeHash(policyHash, manifestHash) {
  const ph = String(policyHash || '').trim().toLowerCase();
  const mh = String(manifestHash || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(ph)) {
    throw new Error('integrity: policyHash must be a 32-byte 0x-hex hash.');
  }
  if (!/^0x[0-9a-f]{64}$/.test(mh)) {
    throw new Error('integrity: manifestHash must be a 32-byte 0x-hex hash.');
  }
  return keccak256(
    Buffer.from(
      POLICY_V2_DOMAIN + canonicalJson({ version: 2, policyHash: ph, manifestHash: mh }),
      'utf8',
    ),
  ).toLowerCase();
}

/**
 * Compute a deterministic integrity manifest for critical mcp/ runtime files and SKILL.md.
 */
export function computeIntegrityManifest({ rootDir = defaultRepoRoot(), files = null } = {}) {
  const root = resolve(rootDir);
  const targetFiles = Array.isArray(files)
    ? [...new Set(files.map(normalizeRelPath))].sort()
    : discoverCriticalFiles(root);
  if (targetFiles.length === 0) {
    throw new Error(`integrity: no critical runtime files found under ${root}.`);
  }
  const hashed = {};
  for (const rel of targetFiles) {
    const { norm, abs } = safeResolve(root, rel);
    if (!existsSync(abs) || !statSync(abs).isFile()) {
      throw new Error(`integrity: required file "${norm}" does not exist under ${root}.`);
    }
    hashed[norm] = sha256File(abs);
  }
  const manifestHash = computeManifestHash(hashed);
  return {
    version: INTEGRITY_MANIFEST_VERSION,
    algorithm: 'sha256',
    fileCount: targetFiles.length,
    files: hashed,
    manifestHash,
  };
}

/**
 * Verify a pinned integrity manifest against the current files on disk.
 * Never throws for tamper mismatches; returns structured { ok, mismatches, error }.
 */
export function verifyIntegrityManifest(expected, { rootDir = defaultRepoRoot() } = {}) {
  const root = resolve(rootDir);
  if (!expected || typeof expected !== 'object' || Array.isArray(expected)) {
    return {
      ok: false,
      manifestHash: '',
      expectedManifestHash: '',
      fileCount: 0,
      mismatches: [],
      error: 'INTEGRITY_MISMATCH: integrity manifest is missing or malformed.',
    };
  }
  const expectedFiles = expected.files;
  if (!expectedFiles || typeof expectedFiles !== 'object' || Array.isArray(expectedFiles)) {
    return {
      ok: false,
      manifestHash: '',
      expectedManifestHash: String(expected.manifestHash || '').toLowerCase(),
      fileCount: 0,
      mismatches: [],
      error: 'INTEGRITY_MISMATCH: integrity manifest has no pinned files map.',
    };
  }
  const keys = Object.keys(expectedFiles).sort();
  if (keys.length === 0) {
    return {
      ok: false,
      manifestHash: '',
      expectedManifestHash: String(expected.manifestHash || '').toLowerCase(),
      fileCount: 0,
      mismatches: [],
      error: 'INTEGRITY_MISMATCH: integrity manifest file list is empty.',
    };
  }

  let declaredManifestHash = String(expected.manifestHash || '').trim().toLowerCase();
  let computedExpectedRoot = '';
  try {
    computedExpectedRoot = computeManifestHash(expectedFiles);
  } catch (e) {
    return {
      ok: false,
      manifestHash: '',
      expectedManifestHash: declaredManifestHash,
      fileCount: keys.length,
      mismatches: [],
      error: `INTEGRITY_MISMATCH: ${(e && e.message) || e}`,
    };
  }

  if (declaredManifestHash && declaredManifestHash !== computedExpectedRoot) {
    return {
      ok: false,
      manifestHash: computedExpectedRoot,
      expectedManifestHash: declaredManifestHash,
      fileCount: keys.length,
      mismatches: [{ file: '<manifest>', reason: 'manifest_hash_mismatch', expected: declaredManifestHash, actual: computedExpectedRoot }],
      error: `INTEGRITY_MISMATCH: declared manifestHash ${declaredManifestHash} does not match pinned files root ${computedExpectedRoot}.`,
    };
  }
  if (!declaredManifestHash) declaredManifestHash = computedExpectedRoot;

  const actualFiles = {};
  const mismatches = [];
  for (const rel of keys) {
    let norm;
    let abs;
    try {
      ({ norm, abs } = safeResolve(root, rel));
    } catch (e) {
      mismatches.push({
        file: String(rel),
        reason: 'invalid_path',
        expected: String(expectedFiles[rel] || '').toLowerCase(),
        actual: '',
      });
      continue;
    }
    const want = String(expectedFiles[rel] || '').trim().toLowerCase();
    if (!existsSync(abs) || !statSync(abs).isFile()) {
      mismatches.push({ file: norm, reason: 'missing', expected: want, actual: '' });
      continue;
    }
    const got = sha256File(abs);
    actualFiles[norm] = got;
    if (got !== want) {
      mismatches.push({ file: norm, reason: 'modified', expected: want, actual: got });
    }
  }

  if (mismatches.length > 0) {
    const names = mismatches.map((m) => `${m.file} (${m.reason})`).join(', ');
    return {
      ok: false,
      manifestHash: '',
      expectedManifestHash: declaredManifestHash,
      fileCount: keys.length,
      mismatches,
      error: `INTEGRITY_MISMATCH: pinned runtime file(s) tampered or missing on disk: ${names}. Re-sign policy.json with the owner keystore after verifying code changes.`,
    };
  }

  const liveManifestHash = computeManifestHash(actualFiles);
  if (liveManifestHash !== declaredManifestHash) {
    return {
      ok: false,
      manifestHash: liveManifestHash,
      expectedManifestHash: declaredManifestHash,
      fileCount: keys.length,
      mismatches: [{ file: '<manifest>', reason: 'manifest_hash_mismatch', expected: declaredManifestHash, actual: liveManifestHash }],
      error: `INTEGRITY_MISMATCH: live manifestHash ${liveManifestHash} does not match pinned ${declaredManifestHash}.`,
    };
  }

  return {
    ok: true,
    manifestHash: liveManifestHash,
    expectedManifestHash: declaredManifestHash,
    fileCount: keys.length,
    mismatches: [],
    error: '',
  };
}

/**
 * Fail-closed wrapper around verifyIntegrityManifest.
 */
export function assertIntegrityManifest(expected, opts = {}) {
  const res = verifyIntegrityManifest(expected, opts);
  if (!res.ok) {
    const err = new Error(res.error);
    err.code = 'INTEGRITY_MISMATCH';
    err.mismatches = res.mismatches;
    throw err;
  }
  return res;
}

export function isIntegrityError(err) {
  if (!err) return false;
  if (err.code === 'INTEGRITY_MISMATCH') return true;
  const msg = String(err.message || err);
  return msg.includes('INTEGRITY_MISMATCH');
}
