import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { slhKeygen } from '../../pq-protocol/test/slh-dsa-ref.mjs';
import {
  MAX_FREEZE_CHUNKS,
  RELEASE_SCHEMA,
  buildReleaseManifest,
  canonicalJson,
  computeManifestDigest,
  inspectFreezeDist,
  rootKeyId,
  signReleaseManifest,
  verifyReleaseManifest,
} from '../manifest.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../..');

function makeTestRootKey(seedByte) {
  const seed = new Uint8Array(48);
  seed.fill(seedByte);
  const { pk, sk } = slhKeygen(seed);
  return {
    keyId: rootKeyId(pk),
    publicKey: pk,
    secretKey: sk,
  };
}

test('W15-W17: buildReleaseManifest produces deterministic inventory with freeze <= 16 chunks', () => {
  const freeze = inspectFreezeDist(repoRoot);
  assert.ok(freeze.pageChunks <= MAX_FREEZE_CHUNKS, `chunks ${freeze.pageChunks} <= 16`);
  assert.equal(freeze.eip3541Clean, true, 'no 0xEF chunk prefix');
  assert.equal(freeze.pageKeccak, freeze.pinnedPageKeccak, 'dist keccak matches host-pin.mjs');

  const opts = { version: 3, expires: '2027-06-01T00:00:00Z' };
  const m1 = buildReleaseManifest(repoRoot, opts);
  const m2 = buildReleaseManifest(repoRoot, opts);

  assert.equal(m1.payload.schema, RELEASE_SCHEMA);
  assert.equal(m1.manifestDigest, m2.manifestDigest, 'manifest digest must be deterministic');
  assert.equal(canonicalJson(m1.payload), canonicalJson(m2.payload));

  // Required categories present
  assert.ok(m1.payload.artifacts['onchain-ui/dist/index.html']);
  assert.ok(m1.payload.artifacts['contracts-pq/src/PQVault.sol']);
  assert.ok(m1.payload.artifacts['contracts-pq/src/SLHDSASHA2128sOpt.sol']);
  assert.ok(m1.payload.artifacts['pq-protocol/vectors/canonical-v1.json']);
  assert.ok(m1.payload.artifacts['pq-protocol/vectors/vault-signed-v1.json']);
  assert.ok(m1.payload.artifacts['signer/Cargo.lock']);

  // Verify against live repo disk + hash anchor
  const res = verifyReleaseManifest(m1, repoRoot, {
    expectedManifestDigest: m1.manifestDigest,
    minVersion: 3,
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(res.ok, true, `verification errors: ${res.errors.join('; ')}`);
  assert.ok(res.verifiedArtifacts >= 14);
});

test('W15-W17: SLH-DSA-SHA2-128s threshold root signing and verification (2-of-2)', () => {
  const key1 = makeTestRootKey(0x11);
  const key2 = makeTestRootKey(0x22);

  const unsigned = buildReleaseManifest(repoRoot, {
    version: 2,
    expires: '2027-06-01T00:00:00Z',
    threshold: 2,
    rootKeyIds: [key1.keyId, key2.keyId],
  });

  const signed = signReleaseManifest(unsigned, [key1, key2]);
  assert.equal(signed.signatures.length, 2);

  const okRes = verifyReleaseManifest(signed, repoRoot, {
    trustedRootKeys: [key1, key2],
    expectedManifestDigest: signed.manifestDigest,
    minVersion: 2,
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(okRes.ok, true, `unexpected errors: ${okRes.errors.join('; ')}`);
  assert.equal(okRes.verifiedSignatures, 2);

  // Duplicate keyId replay must NOT satisfy threshold=2
  const dupManifest = {
    ...signed,
    signatures: [signed.signatures[0], signed.signatures[0]],
  };
  const dupRes = verifyReleaseManifest(dupManifest, repoRoot, {
    trustedRootKeys: [key1, key2],
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(dupRes.ok, false);
  assert.ok(dupRes.errors.some((e) => e.includes('duplicate signature')));

  // Single-bit signature mutation must fail SLH-DSA verification
  const badSigHex = signed.signatures[0].signature;
  const lastNib = badSigHex.slice(-1) === '0' ? '1' : '0';
  const tamperedSig = {
    ...signed,
    signatures: [
      { ...signed.signatures[0], signature: badSigHex.slice(0, -1) + lastNib },
      signed.signatures[1],
    ],
  };
  const badSigRes = verifyReleaseManifest(tamperedSig, repoRoot, {
    trustedRootKeys: [key1, key2],
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(badSigRes.ok, false);
  assert.ok(badSigRes.errors.some((e) => e.includes('invalid SLH-DSA-SHA2-128s signature')));

  // Untrusted key must fail
  const untrustedKey = makeTestRootKey(0x33);
  const untrustedSigned = signReleaseManifest(unsigned, [untrustedKey, key2]);
  const untrustedRes = verifyReleaseManifest(untrustedSigned, repoRoot, {
    trustedRootKeys: [key1, key2],
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(untrustedRes.ok, false);
  assert.ok(untrustedRes.errors.some((e) => e.includes('untrusted root keyId')));
});

test('W15-W17: detects TUF rollback, expiry, hash-anchor mismatch, and on-disk artifact tampering', () => {
  const m = buildReleaseManifest(repoRoot, {
    version: 5,
    expires: '2027-01-01T00:00:00Z',
  });

  // Rollback protection
  const rollback = verifyReleaseManifest(m, repoRoot, {
    minVersion: 6,
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(rollback.ok, false);
  assert.ok(rollback.errors.some((e) => e.includes('rollback')));

  // Expiry protection
  const expired = verifyReleaseManifest(m, repoRoot, {
    minVersion: 5,
    now: '2027-01-02T00:00:00Z',
  });
  assert.equal(expired.ok, false);
  assert.ok(expired.errors.some((e) => e.includes('expired')));

  // Out-of-band hash-anchor mismatch
  const wrongAnchor = verifyReleaseManifest(m, repoRoot, {
    expectedManifestDigest: '0x' + '00'.repeat(32),
    now: '2026-12-10T12:00:00Z',
  });
  assert.equal(wrongAnchor.ok, false);
  assert.ok(wrongAnchor.errors.some((e) => e.includes('hash anchor mismatch')));

  // On-disk tampering in isolated temp copy of artifacts
  const tmp = mkdtempSync(join(tmpdir(), 'blacksmith-rel-'));
  try {
    for (const relPath of Object.keys(m.payload.artifacts)) {
      const dst = join(tmp, relPath);
      mkdirSync(dirname(dst), { recursive: true });
      writeFileSync(dst, readFileSync(join(repoRoot, relPath)));
    }
    // Mutate signer/Cargo.lock by 1 byte
    const lockPath = join(tmp, 'signer/Cargo.lock');
    writeFileSync(lockPath, readFileSync(lockPath, 'utf8') + '\n# tampered\n');

    const tampered = verifyReleaseManifest(m, tmp, {
      expectedManifestDigest: m.manifestDigest,
      now: '2026-12-10T12:00:00Z',
    });
    assert.equal(tampered.ok, false);
    assert.ok(
      tampered.errors.some((e) => e.includes('signer/Cargo.lock')),
      `expected Cargo.lock error, got: ${tampered.errors.join('; ')}`
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('W15-W17: computeManifestDigest changes when any payload field mutates', () => {
  const m = buildReleaseManifest(repoRoot, {
    version: 1,
    expires: '2027-06-01T00:00:00Z',
  });
  const mutatedPayload = structuredClone(m.payload);
  mutatedPayload.tuf.version = 2;
  assert.notEqual(computeManifestDigest(mutatedPayload), m.manifestDigest);
});
