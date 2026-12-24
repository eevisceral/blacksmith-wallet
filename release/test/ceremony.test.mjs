/**
 * End-to-end offline SLH-DSA-SHA2-128s dual-mirror release ceremony test (W15–W17):
 *   generateReleaseRootKey -> buildReleaseManifest -> signReleaseManifest
 *   -> serve manifest + artifacts from 2 independent HTTP mirrors
 *   -> fetchAndVerifyDualMirrors succeeds
 *   -> tampering with mirror 2's manifest or served artifact fails closed.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildReleaseManifest,
  fetchAndVerifyDualMirrors,
  generateReleaseRootKey,
  signReleaseManifest,
} from '../manifest.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../..');

function startMirrorServer(getState) {
  return new Promise((resolveSrv, rejectSrv) => {
    const srv = http.createServer((req, res) => {
      const state = getState();
      if (state.httpError) {
        res.writeHead(state.httpError);
        res.end('mirror unavailable');
        return;
      }
      if (req.url === '/manifest.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(state.manifest));
        return;
      }
      if (req.url && req.url.startsWith('/artifacts/')) {
        const rel = decodeURIComponent(req.url.slice('/artifacts/'.length));
        if (state.artifactOverrides && Object.hasOwn(state.artifactOverrides, rel)) {
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          res.end(state.artifactOverrides[rel]);
          return;
        }
        const resolved = resolve(repoRoot, rel);
        if (!resolved.startsWith(repoRoot + sep) || !existsSync(resolved)) {
          res.writeHead(404);
          res.end('not found');
          return;
        }
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end(readFileSync(resolved));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
    srv.on('error', rejectSrv);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      resolveSrv({ srv, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function closeServer(srv) {
  return new Promise((resolveClose) => srv.close(resolveClose));
}

async function materializeArtifactsFromMirror(baseUrl, manifest, destRoot) {
  for (const relPath of Object.keys(manifest.payload.artifacts)) {
    const resp = await fetch(`${baseUrl}/artifacts/${encodeURIComponent(relPath)}`);
    assert.equal(resp.status, 200, `mirror ${baseUrl} must serve ${relPath}`);
    const buf = Buffer.from(await resp.arrayBuffer());
    const outPath = join(destRoot, relPath);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, buf);
  }
}

test('End-to-end dual-mirror release ceremony succeeds on honest mirrors and fails closed on mirror tampering', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'blacksmith-ceremony-'));
  let m1 = null;
  let m2 = null;

  try {
    // 1. Offline SLH-DSA-SHA2-128s release root key generation
    const rootKey = generateReleaseRootKey();
    assert.equal(rootKey.algorithm, 'SLH-DSA-SHA2-128s');
    assert.match(rootKey.keyId, /^0x[0-9a-f]{32}$/);

    // 2. Start 2 independent local HTTP mirrors
    const m1State = { manifest: null, artifactOverrides: {}, httpError: 0 };
    const m2State = { manifest: null, artifactOverrides: {}, httpError: 0 };
    m1 = await startMirrorServer(() => m1State);
    m2 = await startMirrorServer(() => m2State);

    // 3. Build and sign manifest anchored to the two mirror distribution routes
    const unsigned = buildReleaseManifest(repoRoot, {
      version: 1,
      threshold: 1,
      rootKeyIds: [rootKey.keyId],
      distributionRoutes: [`${m1.baseUrl}/manifest.json`, `${m2.baseUrl}/manifest.json`],
    });
    const signed = signReleaseManifest(unsigned, [rootKey]);
    assert.equal(signed.signatures.length, 1);

    m1State.manifest = signed;
    m2State.manifest = structuredClone(signed);

    const sources = [
      { mirrorId: 'mirror-1', url: `${m1.baseUrl}/manifest.json` },
      { mirrorId: 'mirror-2', url: `${m2.baseUrl}/manifest.json` },
    ];
    const verifyOpts = {
      trustedRootKeys: [rootKey.publicBundle],
      requireSignatures: true,
      expectedManifestDigest: signed.manifestDigest,
      minVersion: 1,
    };

    // 4. Download artifacts from mirror 1 & mirror 2 into a clean staging tree and verify dual-mirror quorum
    const cleanStage = join(tmp, 'clean-stage');
    await materializeArtifactsFromMirror(m1.baseUrl, signed, cleanStage);
    const m2DistResp = await fetch(
      `${m2.baseUrl}/artifacts/${encodeURIComponent('onchain-ui/dist/index.html')}`
    );
    const m2DistBuf = Buffer.from(await m2DistResp.arrayBuffer());
    const m2DistSha = '0x' + createHash('sha256').update(m2DistBuf).digest('hex');
    assert.equal(
      m2DistSha,
      signed.payload.artifacts['onchain-ui/dist/index.html'].sha256,
      'mirror-2 served artifact SHA-256 must match signed manifest'
    );

    const okRes = await fetchAndVerifyDualMirrors(sources, cleanStage, verifyOpts);
    assert.equal(okRes.ok, true, `expected dual-mirror verification to pass: ${okRes.errors.join('; ')}`);
    assert.equal(okRes.mirrorCount, 2);
    assert.equal(okRes.verifiedSignatures, 1);
    assert.equal(okRes.agreedDigest, signed.manifestDigest);

    // 5. Tamper with mirror 2's manifest -> must fail closed
    m2State.manifest = structuredClone(signed);
    m2State.manifest.payload.freeze.pageBytes += 1;
    const tamperedManifestRes = await fetchAndVerifyDualMirrors(sources, cleanStage, verifyOpts);
    assert.equal(tamperedManifestRes.ok, false, 'tampered mirror-2 manifest must fail closed');
    assert.ok(tamperedManifestRes.errors.length > 0);

    // Restore honest manifest on mirror 2, then tamper with mirror 2's served artifact
    m2State.manifest = structuredClone(signed);
    const origDist = readFileSync(join(repoRoot, 'onchain-ui/dist/index.html'));
    const tamperedDist = Buffer.from(origDist);
    tamperedDist[tamperedDist.length - 1] ^= 0xff;
    m2State.artifactOverrides['onchain-ui/dist/index.html'] = tamperedDist;

    const tamperedStage = join(tmp, 'tampered-stage');
    await materializeArtifactsFromMirror(m2.baseUrl, signed, tamperedStage);
    const tamperedArtifactRes = await fetchAndVerifyDualMirrors(sources, tamperedStage, verifyOpts);
    assert.equal(tamperedArtifactRes.ok, false, 'tampered mirror-2 artifact must fail closed');
    assert.match(tamperedArtifactRes.errors.join(' '), /SHA-256 mismatch|pageKeccak mismatch/i);

    // 6. Unreachable / HTTP 500 mirror 2 -> must reject (fail closed)
    m2State.httpError = 500;
    await assert.rejects(() => fetchAndVerifyDualMirrors(sources, cleanStage, verifyOpts), /HTTP 500/);
  } finally {
    if (m1) await closeServer(m1.srv);
    if (m2) await closeServer(m2.srv);
    rmSync(tmp, { recursive: true, force: true });
  }
});
