#!/usr/bin/env node
/**
 * Verifiable Safety Attestation Bundles (`mcp/attestation.mjs`).
 * Packages policy hash, policy.json.sig v2 integrity manifest, SHA-256 hash-chained
 * audit ledger head + verification result, circuit breaker state, tombstones count,
 * and immutable V1 VersionHost pin into a deterministic, optionally owner-signed
 * JSON bundle with a 100% offline verifier. Zero runtime npm dependencies.
 */
import { isEntrypoint } from './entrypoint.mjs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { ACCOUNT_FACTORY, isAddress } from '../onchain-ui/kernel.mjs';
import { PAGE_KECCAK, VERSION_HOST } from '../onchain-ui/host-pin.mjs';
import { castKeyAddress, castSign, castVerify } from './cast-sign.mjs';
import { blacksmithHome, canonicalJson, policyPath, policySigPath, policyStatus } from './policy.mjs';
import {
  computeIntegrityManifest,
  computeManifestHash,
  defaultRepoRoot,
  verifyIntegrityManifest,
} from './integrity.mjs';
import { verifyAuditChain } from './audit.mjs';
import { getBreakerState } from './monitor.mjs';
import { listTombstones } from './tombstone.mjs';

export const ATTESTATION_SCHEMA = 'blacksmith.safety-attestation/v1';
export const ATTESTATION_VERSION = 1;
export const ATTESTATION_DOMAIN = 'blacksmith-safety-attestation-v1\n';

const HASH32_RE = /^0x[0-9a-f]{64}$/i;
const SIG65_RE = /^0x[0-9a-f]{130}$/i;

function hashesEqual(a, b) {
  const sa = String(a || '').trim().toLowerCase();
  const sb = String(b || '').trim().toLowerCase();
  if (!HASH32_RE.test(sa) || !HASH32_RE.test(sb)) return false;
  return timingSafeEqual(Buffer.from(sa, 'utf8'), Buffer.from(sb, 'utf8'));
}

export function computeBundleHash(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('attestation: payload must be a JSON object.');
  }
  return '0x' + createHash('sha256').update(ATTESTATION_DOMAIN + canonicalJson(payload), 'utf8').digest('hex');
}

function readPolicySigDoc(sigFile) {
  if (!sigFile || !existsSync(sigFile)) return null;
  try {
    const raw = readFileSync(sigFile, 'utf8').trim();
    if (!raw.startsWith('{')) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Generate a verifiable Safety Attestation Bundle capturing policy hash,
 * policy.json.sig v2 integrity manifest, audit ledger head + chain verification,
 * circuit breaker state, tombstones count, and V1 freeze pin.
 */
export function generateSafetyAttestation({
  homeDir = blacksmithHome(),
  policyFile,
  sigFile,
  rootDir = defaultRepoRoot(),
  expectedOwner = '',
  includeFileHashes = true,
  sign = false,
  keystoreFile = '',
  passwordFile = '',
  now = Date.now(),
} = {}) {
  const resolvedPolicyFile = policyFile || (homeDir ? resolve(homeDir, 'policy.json') : policyPath());
  const resolvedSigFile = sigFile || policySigPath(resolvedPolicyFile);

  const polStatus = policyStatus({
    policyFile: resolvedPolicyFile,
    sigFile: resolvedSigFile,
    rootDir,
    ...(expectedOwner ? { expectedOwner } : {}),
  });

  const sigDoc = readPolicySigDoc(resolvedSigFile);
  let integrity;
  if (sigDoc && Number(sigDoc.version) === 2 && sigDoc.integrity && sigDoc.integrity.files) {
    const check = verifyIntegrityManifest(
      { manifestHash: sigDoc.manifestHash, files: sigDoc.integrity.files },
      { rootDir },
    );
    integrity = {
      sigVersion: 2,
      algorithm: String(sigDoc.integrity.algorithm || 'sha256'),
      manifestHash: String(sigDoc.manifestHash || '').toLowerCase(),
      envelopeHash: String(sigDoc.envelopeHash || '').toLowerCase(),
      fileCount: check.fileCount,
      verified: check.ok,
      mismatches: check.mismatches,
      ...(includeFileHashes ? { files: sigDoc.integrity.files } : {}),
      ...(check.error ? { error: check.error } : {}),
    };
  } else {
    let liveManifest = null;
    let liveErr = '';
    try {
      liveManifest = computeIntegrityManifest({ rootDir });
    } catch (e) {
      liveErr = (e && e.message) || String(e);
    }
    integrity = {
      sigVersion: sigDoc ? Number(sigDoc.version || 1) : 0,
      algorithm: 'sha256',
      manifestHash: liveManifest ? liveManifest.manifestHash : '',
      envelopeHash: '',
      fileCount: liveManifest ? liveManifest.fileCount : 0,
      verified: false,
      mismatches: [],
      ...(includeFileHashes && liveManifest ? { files: liveManifest.files } : {}),
      ...(liveErr ? { error: liveErr } : {}),
    };
  }

  const auditRes = verifyAuditChain({ homeDir });
  const breakerDoc = getBreakerState({ homeDir });
  const tombRes = listTombstones({ homeDir });

  const payload = {
    schema: ATTESTATION_SCHEMA,
    version: ATTESTATION_VERSION,
    generatedAt: Number(now),
    policy: {
      hash: String(polStatus.hash || '').toLowerCase(),
      version: Number(polStatus.version || 0),
      valid: Boolean(polStatus.valid),
      missing: Boolean(polStatus.missing),
      signed: Boolean(polStatus.signed),
      sigVersion: Number(polStatus.sigVersion || 0),
      signer: String(polStatus.signer || '').toLowerCase(),
      requireSignedPolicy: Boolean(polStatus.requireSignedPolicy),
      requireIntegrityManifest: Boolean(polStatus.requireIntegrityManifest),
      ...(polStatus.error ? { error: polStatus.error } : {}),
    },
    integrity,
    audit: {
      ok: Boolean(auditRes.ok),
      count: Number(auditRes.count || 0),
      headHash: String(auditRes.headHash || '').toLowerCase(),
      firstSeq: Number(auditRes.firstSeq || 0),
      lastSeq: Number(auditRes.lastSeq || 0),
      ...(auditRes.error ? { error: auditRes.error } : {}),
    },
    circuitBreaker: {
      state: String(breakerDoc.state || 'TRIPPED'),
      reason: String(breakerDoc.reason || ''),
      triggeredRule: String(breakerDoc.triggered_rule || ''),
      transitionCount: Number(breakerDoc.transition_count || 0),
      trippedAt: breakerDoc.tripped_at ?? null,
      resetAt: breakerDoc.reset_at ?? null,
      updatedAt: Number(breakerDoc.updated_at || 0),
    },
    tombstones: {
      ok: Boolean(tombRes.ok),
      recordsCount: Number(tombRes.count || 0),
      revokedKeysCount: Array.isArray(tombRes.keys) ? tombRes.keys.length : 0,
      globalEpoch: Number(tombRes.globalEpoch || 0),
      headHash: String(tombRes.headHash || '').toLowerCase(),
      ...(tombRes.error ? { error: tombRes.error } : {}),
    },
    pagePin: {
      versionHost: VERSION_HOST.toLowerCase(),
      pageKeccak: PAGE_KECCAK.toLowerCase(),
      accountFactory: ACCOUNT_FACTORY.toLowerCase(),
    },
  };

  const bundleHash = computeBundleHash(payload);

  let attestationSignature = null;
  if (sign || (keystoreFile && passwordFile)) {
    const ks = keystoreFile || resolve(homeDir, 'keystore.json');
    if (!ks || !existsSync(ks)) {
      throw new Error(`attestation: owner keystore not found at ${ks}.`);
    }
    if (!passwordFile || !existsSync(passwordFile)) {
      throw new Error('attestation: signing requires a mode-0600 passwordFile.');
    }
    if ((statSync(passwordFile).mode & 0o077) !== 0) {
      throw new Error(`attestation: passwordFile ${passwordFile} must be mode 0600.`);
    }
    const signer = castKeyAddress(ks, passwordFile).toLowerCase();
    const signature = castSign(ks, passwordFile, bundleHash, { personal: true });
    attestationSignature = {
      algorithm: 'eip191-secp256k1',
      signer,
      signature,
    };
  }

  return {
    schema: ATTESTATION_SCHEMA,
    version: ATTESTATION_VERSION,
    bundleHash,
    payload,
    attestationSignature,
  };
}

/**
 * Offline verifier for a Safety Attestation Bundle.
 * Recomputes bundleHash, checks optional EIP-191 owner signature, verifies embedded
 * integrity manifest root (and optionally live disk files), audit chain status,
 * circuit breaker state, and tombstone registry status.
 */
export function verifySafetyAttestation(
  bundle,
  {
    expectedOwner = '',
    expectedPolicyHash = '',
    expectedManifestHash = '',
    requireAuditValid = true,
    requireArmed = false,
    requireSignedBundle = false,
    requireIntegrityV2 = false,
    verifyFilesOnDisk = false,
    rootDir = defaultRepoRoot(),
  } = {},
) {
  const errors = [];
  const checks = {
    schemaValid: false,
    bundleHashValid: false,
    signatureValid: null,
    policyHashMatch: null,
    integrityRootValid: null,
    diskFilesValid: null,
    auditValid: false,
    breakerArmed: false,
    tombstonesValid: false,
  };

  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return {
      ok: false,
      bundleHash: '',
      signer: '',
      checks,
      errors: ['Bundle must be a JSON object.'],
    };
  }

  if (bundle.schema !== ATTESTATION_SCHEMA || Number(bundle.version) !== ATTESTATION_VERSION) {
    errors.push(`Unsupported attestation schema/version (${bundle.schema} v${bundle.version}).`);
  } else if (!bundle.payload || typeof bundle.payload !== 'object' || Array.isArray(bundle.payload)) {
    errors.push('Bundle is missing payload object.');
  } else {
    checks.schemaValid = true;
  }

  let recomputed = '';
  if (checks.schemaValid) {
    try {
      recomputed = computeBundleHash(bundle.payload);
      if (hashesEqual(bundle.bundleHash, recomputed)) {
        checks.bundleHashValid = true;
      } else {
        errors.push(`bundleHash mismatch: declared ${bundle.bundleHash}, computed ${recomputed} (bundle tampered).`);
      }
    } catch (e) {
      errors.push(`Failed to compute bundleHash: ${(e && e.message) || e}`);
    }
  }

  const p = bundle.payload || {};
  let verifiedSigner = '';

  if (bundle.attestationSignature) {
    const sigObj = bundle.attestationSignature;
    const signer = String((sigObj && sigObj.signer) || '').trim().toLowerCase();
    const signature = String((sigObj && sigObj.signature) || '').trim();
    if (!isAddress(signer) || !SIG65_RE.test(signature)) {
      checks.signatureValid = false;
      errors.push('attestationSignature has invalid signer address or 65-byte ECDSA signature.');
    } else if (!checks.bundleHashValid) {
      checks.signatureValid = false;
      errors.push('Cannot trust attestationSignature because bundleHash is invalid.');
    } else {
      const sigOk = castVerify(signer, recomputed, signature, { personal: true });
      if (!sigOk) {
        checks.signatureValid = false;
        errors.push(`attestationSignature verification failed for signer ${signer}.`);
      } else if (expectedOwner && signer !== String(expectedOwner).trim().toLowerCase()) {
        checks.signatureValid = false;
        errors.push(`attestationSignature signer ${signer} does not match expectedOwner ${expectedOwner}.`);
      } else {
        checks.signatureValid = true;
        verifiedSigner = signer;
      }
    }
  } else if (requireSignedBundle) {
    checks.signatureValid = false;
    errors.push('Bundle is unsigned, but requireSignedBundle is enabled.');
  }

  if (expectedPolicyHash) {
    const gotPh = String((p.policy && p.policy.hash) || '').toLowerCase();
    if (hashesEqual(gotPh, expectedPolicyHash)) {
      checks.policyHashMatch = true;
    } else {
      checks.policyHashMatch = false;
      errors.push(`Policy hash ${gotPh || '(empty)'} does not match expected ${expectedPolicyHash}.`);
    }
  }

  const integ = p.integrity || {};
  if (requireIntegrityV2 && (Number(integ.sigVersion) !== 2 || !integ.verified)) {
    errors.push('policy.json.sig v2 verified integrity manifest is required.');
  }
  if (verifyFilesOnDisk && (!integ.files || typeof integ.files !== 'object' || !Object.keys(integ.files).length)) {
    checks.diskFilesValid = false;
    errors.push('Disk verification requires embedded file hashes.');
  } else if (integ.files && typeof integ.files === 'object') {
    try {
      const root = computeManifestHash(integ.files);
      if (integ.manifestHash && !hashesEqual(root, integ.manifestHash)) {
        checks.integrityRootValid = false;
        errors.push(`Embedded integrity files root ${root} does not match manifestHash ${integ.manifestHash}.`);
      } else {
        checks.integrityRootValid = true;
      }
    } catch (e) {
      checks.integrityRootValid = false;
      errors.push(`Embedded integrity files map invalid: ${(e && e.message) || e}`);
    }
    if (verifyFilesOnDisk) {
      const diskRes = verifyIntegrityManifest(
        { manifestHash: integ.manifestHash, files: integ.files },
        { rootDir },
      );
      checks.diskFilesValid = diskRes.ok;
      if (!diskRes.ok) errors.push(diskRes.error);
    }
  }
  if (expectedManifestHash) {
    if (!hashesEqual(integ.manifestHash, expectedManifestHash)) {
      checks.integrityRootValid = false;
      errors.push(`Manifest hash ${integ.manifestHash || '(empty)'} does not match expected ${expectedManifestHash}.`);
    }
  }

  checks.auditValid = Boolean(p.audit && p.audit.ok === true && HASH32_RE.test(String(p.audit.headHash || '')));
  if (requireAuditValid && !checks.auditValid) {
    errors.push(`Audit ledger verification failed: ${(p.audit && p.audit.error) || 'invalid or missing audit state'}.`);
  }

  const breakerState = String((p.circuitBreaker && p.circuitBreaker.state) || '');
  checks.breakerArmed = breakerState === 'ARMED';
  if (requireArmed && !checks.breakerArmed) {
    errors.push(`Circuit breaker is ${breakerState || 'UNKNOWN'} (expected ARMED).`);
  }

  checks.tombstonesValid = Boolean(p.tombstones && p.tombstones.ok === true);
  if (!checks.tombstonesValid) {
    errors.push(`Tombstone registry invalid: ${(p.tombstones && p.tombstones.error) || 'unknown error'}.`);
  }

  return {
    ok: errors.length === 0,
    bundleHash: recomputed || String(bundle.bundleHash || ''),
    signer: verifiedSigner,
    checks,
    errors,
  };
}

const USAGE = `Usage: blacksmith-attest <generate|verify> [options]

Commands:
  generate [options]     Generate a Safety Attestation Bundle JSON
    --home <dir>         Data directory (default: BLACKSMITH_HOME or ~/.blacksmith)
    --root-dir <dir>     Repository root for integrity verification
    --out <file>         Write bundle JSON to file (mode 0600) instead of stdout
    --sign               Sign bundleHash with owner keystore
    --keystore <file>    Owner keystore path (default: <home>/keystore.json)
    --pass-file <file>   Mode-0600 passphrase file for signing

  verify <bundle.json>   Verify a Safety Attestation Bundle offline
    --owner <0x...>      Expected owner address for signed bundles
    --require-signed     Fail if bundle is unsigned
    --require-armed      Fail if circuit breaker is not ARMED
    --require-v2         Fail if policy.json.sig v2 integrity manifest is not verified
    --verify-files       Also verify pinned files against disk
    --root-dir <dir>     Repository root for --verify-files
    --json               Output JSON verification result
`;

export function runAttestationCli(argv, io = {}) {
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const stderr = io.stderr || ((s) => process.stderr.write(s));
  const args = Array.isArray(argv) ? argv : [];
  if (!args.length || args.includes('-h') || args.includes('--help')) {
    stdout(USAGE);
    return { exitCode: 0, help: true };
  }

  const cmd = String(args[0]).toLowerCase();
  const flags = {};
  const pos = [];
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (
      a === '--sign' ||
      a === '--require-signed' ||
      a === '--require-armed' ||
      a === '--require-v2' ||
      a === '--verify-files' ||
      a === '--json'
    ) {
      flags[a.slice(2)] = true;
    } else if (a.startsWith('--') && a.includes('=')) {
      const idx = a.indexOf('=');
      flags[a.slice(2, idx)] = a.slice(idx + 1);
    } else if (a.startsWith('--') && i + 1 < args.length) {
      flags[a.slice(2)] = args[++i];
    } else {
      pos.push(a);
    }
  }

  if (cmd === 'generate') {
    const bundle = generateSafetyAttestation({
      homeDir: flags.home ? resolve(flags.home) : blacksmithHome(),
      rootDir: flags['root-dir'] ? resolve(flags['root-dir']) : defaultRepoRoot(),
      sign: Boolean(flags.sign),
      keystoreFile: flags.keystore ? resolve(flags.keystore) : '',
      passwordFile: flags['pass-file'] || process.env.BLACKSMITH_KEYSTORE_PASS_FILE || '',
    });
    const text = JSON.stringify(bundle, null, 2) + '\n';
    if (flags.out) {
      const outPath = resolve(flags.out);
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, text, { mode: 0o600 });
      chmodSync(outPath, 0o600);
      stdout(`Wrote Safety Attestation Bundle (${bundle.bundleHash}) to ${outPath}\n`);
    } else {
      stdout(text);
    }
    return { exitCode: 0, bundle };
  }

  if (cmd === 'verify') {
    const file = pos[0] || flags.file;
    if (!file) throw new Error('verify requires a path to a Safety Attestation Bundle JSON file.');
    const parsed = JSON.parse(readFileSync(resolve(file), 'utf8'));
    const res = verifySafetyAttestation(parsed, {
      expectedOwner: flags.owner || '',
      requireSignedBundle: Boolean(flags['require-signed']),
      requireArmed: Boolean(flags['require-armed']),
      requireIntegrityV2: Boolean(flags['require-v2']),
      verifyFilesOnDisk: Boolean(flags['verify-files']),
      rootDir: flags['root-dir'] ? resolve(flags['root-dir']) : defaultRepoRoot(),
    });
    if (flags.json) {
      stdout(JSON.stringify(res, null, 2) + '\n');
    } else if (res.ok) {
      stdout(`OK Safety Attestation Bundle verified (${res.bundleHash})\n`);
      if (res.signer) stdout(`  signer: ${res.signer}\n`);
    } else {
      stderr(`FAIL Safety Attestation Bundle verification:\n`);
      for (const e of res.errors) stderr(`  - ${e}\n`);
    }
    return { exitCode: res.ok ? 0 : 1, result: res };
  }

  throw new Error(`Unknown attestation subcommand "${cmd}". Use generate or verify.`);
}

if (isEntrypoint(import.meta)) {
  try {
    const r = runAttestationCli(process.argv.slice(2));
    process.exit(r.exitCode);
  } catch (e) {
    process.stderr.write(((e && e.message) || String(e)) + '\n');
    process.exit(1);
  }
}
