import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { statSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
import { slhKeygen } from '../../pq-protocol/test/slh-dsa-ref.mjs';
import {
  MAX_FREEZE_CHUNKS,
  RELEASE_SCHEMA,
  buildReleaseManifest,
  canonicalJson,
  computeManifestDigest,
  fetchAndVerifyDualMirrors,
  generateReleaseRootKey,
  inspectFreezeDist,
  rootKeyId,
  signReleaseManifest,
  verifyDualMirrorQuorum,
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

test('W15-W17: offline root ceremony CLI + dual-mirror quorum verification (success and divergence/tamper)', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'blacksmith-ceremony-'));
  let srv1 = null;
  let srv2 = null;

  try {
    const cliPath = join(repoRoot, 'release/cli.mjs');
    const sk1 = join(tmp, 'root1.secret.json');
    const pk1 = join(tmp, 'root1.public.json');
    const sk2 = join(tmp, 'root2.secret.json');
    const pk2 = join(tmp, 'root2.public.json');
    const unsignedPath = join(tmp, 'unsigned.json');
    const signedPath = join(tmp, 'signed.json');

    // 1. Offline ceremony keygen for 2 independent root signers
    const pub1 = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'keygen', '--out', sk1, '--pub-out', pk1], {
        encoding: 'utf8',
      })
    );
    const pub2 = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'keygen', '--out', sk2, '--pub-out', pk2], {
        encoding: 'utf8',
      })
    );
    assert.notEqual(pub1.keyId, pub2.keyId);
    assert.equal(pub1.algorithm, 'SLH-DSA-SHA2-128s');

    // 2. Generate threshold=2 manifest and sign with both offline root keys
    execFileSync(
      process.execPath,
      [
        cliPath,
        'generate',
        '--out',
        unsignedPath,
        '--version',
        '4',
        '--threshold',
        '2',
        '--expires',
        new Date(Date.now() + 30 * 86400000).toISOString(),
        '--root-key',
        pk1,
        '--root-key',
        pk2,
      ],
      { encoding: 'utf8' }
    );

    const signOut = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'sign', '--manifest', unsignedPath, '--key', sk1, '--key', sk2, '--out', signedPath],
        { encoding: 'utf8' }
      )
    );
    assert.equal(signOut.status, 'signed');
    assert.equal(signOut.signatureCount, 2);

    // 3. CLI verify with both public root keys + hash anchor
    const verifyOut = JSON.parse(
      execFileSync(
        process.execPath,
        [
          cliPath,
          'verify',
          '--manifest',
          signedPath,
          '--anchor',
          signOut.manifestDigest,
          '--min-version',
          '4',
          '--root-key',
          pk1,
          '--root-key',
          pk2,
          '--require-signatures',
        ],
        { encoding: 'utf8' }
      )
    );
    assert.equal(verifyOut.ok, true);
    assert.equal(verifyOut.verifiedSignatures, 2);

    // 4. Dual-mirror HTTP quorum verification
    const signedRaw = readFileSync(signedPath, 'utf8');
    const signedObj = JSON.parse(signedRaw);

    srv1 = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(signedRaw);
    });
    srv2 = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(signedRaw);
    });
    await new Promise((r) => srv1.listen(0, '127.0.0.1', r));
    await new Promise((r) => srv2.listen(0, '127.0.0.1', r));

    const url1 = `http://127.0.0.1:${srv1.address().port}/manifest.json`;
    const url2 = `http://127.0.0.1:${srv2.address().port}/manifest.json`;

    const { stdout: cliMirrorStdout } = await execFileAsync(
      process.execPath,
      [
        cliPath,
        'verify-mirrors',
        '--mirror',
        url1,
        '--mirror',
        url2,
        '--anchor',
        signOut.manifestDigest,
        '--min-version',
        '4',
        '--root-key',
        pk1,
        '--root-key',
        pk2,
        '--require-signatures',
      ],
      { encoding: 'utf8' }
    );
    const cliMirrorOut = JSON.parse(cliMirrorStdout);
    assert.equal(cliMirrorOut.ok, true);
    assert.equal(cliMirrorOut.mirrorCount, 2);
    assert.equal(cliMirrorOut.agreedDigest, signOut.manifestDigest);
    assert.equal(cliMirrorOut.verifiedSignatures, 2);

    // 5. Rejects single mirror (< 2) and duplicate mirror URL
    const single = verifyDualMirrorQuorum(
      [{ mirrorId: 'm1', url: url1, manifest: signedObj }],
      repoRoot,
      { trustedRootKeys: [pub1, pub2], now: '2026-12-10T12:00:00Z' }
    );
    assert.equal(single.ok, false);

    const dupUrl = await fetchAndVerifyDualMirrors([url1, url1], repoRoot, {
      trustedRootKeys: [pub1, pub2],
      now: '2026-12-10T12:00:00Z',
    });
    assert.equal(dupUrl.ok, false);
    assert.ok(dupUrl.errors.some((e) => e.includes('duplicate mirror url')));

    // 6. Rejects divergent mirror payload / digest
    const altKey1 = generateReleaseRootKey({ seed: new Uint8Array(48).fill(0x5a) });
    const altManifest = signReleaseManifest(
      buildReleaseManifest(repoRoot, {
        version: 5,
        expires: '2027-06-01T00:00:00Z',
        threshold: 2,
        rootKeyIds: [pub1.keyId, pub2.keyId],
      }),
      [
        JSON.parse(readFileSync(sk1, 'utf8')),
        JSON.parse(readFileSync(sk2, 'utf8')),
      ]
    );
    assert.ok(altKey1.publicBundle.keyId);
    const divergent = verifyDualMirrorQuorum(
      [
        { mirrorId: 'mirror-a', url: url1, manifest: signedObj },
        { mirrorId: 'mirror-b', url: url2, manifest: altManifest },
      ],
      repoRoot,
      { trustedRootKeys: [pub1, pub2], now: '2026-12-10T12:00:00Z' }
    );
    assert.equal(divergent.ok, false);
    assert.ok(divergent.errors.some((e) => e.includes('mirror divergence')));

    // 7. Rejects tampered signature on second mirror
    const badMirror = structuredClone(signedObj);
    const s0 = badMirror.signatures[0].signature;
    badMirror.signatures[0].signature = s0.slice(0, -1) + (s0.endsWith('0') ? '1' : '0');
    const tampered = verifyDualMirrorQuorum(
      [
        { mirrorId: 'mirror-a', url: url1, manifest: signedObj },
        { mirrorId: 'mirror-b', url: url2, manifest: badMirror },
      ],
      repoRoot,
      { trustedRootKeys: [pub1, pub2], now: '2026-12-10T12:00:00Z' }
    );
    assert.equal(tampered.ok, false);
    assert.ok(tampered.errors.some((e) => e.includes('invalid SLH-DSA-SHA2-128s signature')));
  } finally {
    if (srv1) srv1.close();
    if (srv2) srv2.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('keygen preserves existing destinations and creates private root files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'release-output-'));
  try {
    const secret = join(dir, 'root.json');
    const pub = join(dir, 'pub.json');
    const generate = () => execFileSync(process.execPath,
      [join(repoRoot, 'release/cli.mjs'), 'keygen', '--out', secret, '--pub-out', pub], { stdio: 'pipe' });
    generate();
    const original = readFileSync(secret);
    if (process.platform !== 'win32') assert.equal(statSync(secret).mode & 0o777, 0o600);
    assert.throws(generate, /EEXIST/);
    assert.deepEqual(readFileSync(secret), original);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('release verification requires a trusted quorum independent of release metadata', () => {
  const key = makeTestRootKey(55);
  const manifest = buildReleaseManifest(repoRoot, { rootKeyIds: [key.keyId] });
  for (const threshold of [0, -1, '1', 1.5, 2, null]) {
    const candidate = structuredClone(manifest);
    candidate.payload.tuf.rootAnchor.threshold = threshold;
    candidate.manifestDigest = computeManifestDigest(candidate.payload);
    const result = verifyReleaseManifest(candidate, repoRoot, { trustedRootKeys: [key] });
    assert.equal(result.ok, false);
    assert.match(result.errors.join(' '), /trusted policy/);
  }
  assert.equal(verifyReleaseManifest(manifest, repoRoot, { requireSignatures: true }).ok, false);
  assert.throws(() => buildReleaseManifest(repoRoot, { threshold: 2, rootKeyIds: [key.keyId] }), /threshold/);
});
