import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeExecute, hashUserOp } from '../../onchain-ui/kernel.mjs';
import { PAGE_KECCAK, VERSION_HOST } from '../../onchain-ui/host-pin.mjs';
import { encryptKeystore } from '../eth-crypto.mjs';
import {
  BASE_SEPOLIA_CHAIN_ID,
  BASE_SEPOLIA_PRESET,
  buildBaseSepoliaWalkthrough,
  buildMcpConfigs,
  runInit,
} from '../init-cli.mjs';
import { runBlacksmithCli } from '../bin/blacksmith-mcp.mjs';
import { startCompanionServer } from '../companion-server.mjs';
import {
  generateSafetyAttestation,
  runAttestationCli,
  verifySafetyAttestation,
} from '../attestation.mjs';
import {
  VSOCK_FRAME_TYPES,
  buildAttestationQuote,
  createVsockFrameDecoder,
  encodeVsockFrame,
  parseVsockAddress,
  verifyAttestationQuote,
} from '../daemon/vsock-transport.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { isSignerdConfigured, signerdCall } from '../daemon/client.mjs';
import { enqueueApproval } from '../approvals.mjs';
import { appendAuditEvent } from '../audit.mjs';
import { tripBreaker } from '../monitor.mjs';
import { signPolicyFile } from '../policy.mjs';
import { recordTombstone } from '../tombstone.mjs';
import { callTool } from '../tools.mjs';

const ANVIL_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const ANVIL_ADDR = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const SENDER = '0x1111111111111111111111111111111111111111';
const RECIP = '0x2222222222222222222222222222222222222222';
const SESSION_KEY = '0x3333333333333333333333333333333333333333';

function mkTempDir(t, prefix = 'bs-p12-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
    }
  });
  return dir;
}

function writeOwnerKeystore(dir, pass = 'p12-pass-secret') {
  const ksPath = join(dir, 'keystore.json');
  const pwPath = join(dir, 'pass.txt');
  const ks = encryptKeystore(ANVIL_KEY, pass, ANVIL_ADDR);
  writeFileSync(ksPath, JSON.stringify(ks, null, 2) + '\n', { mode: 0o600 });
  writeFileSync(pwPath, pass + '\n', { mode: 0o600 });
  chmodSync(ksPath, 0o600);
  chmodSync(pwPath, 0o600);
  return { ksPath, pwPath };
}

function makeSampleOp(nonce = 0n, valueWei = 100_000_000_000_000n) {
  return {
    sender: SENDER,
    nonce,
    initCode: '0x',
    callData: encodeExecute(RECIP, valueWei, '0x'),
    callGasLimit: 120_000n,
    verificationGasLimit: 250_000n,
    preVerificationGas: 60_000n,
    maxFeePerGas: 1_500_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: '0x',
  };
}

function rawHttpRequest({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
          }
          resolveReq({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', rejectReq);
    if (body != null) req.write(typeof body === 'string' ? body : JSON.stringify(body));
    req.end();
  });
}

// 1. Zero-friction init, 5-IDE snippets & Base Sepolia $1 guided first UserOp
test('Phase 12 onboarding: 5-IDE MCP snippets, unified blacksmith-mcp init, and Base Sepolia $1 walkthrough', async (t) => {
  const homeDir = mkTempDir(t);

  // 5-IDE config snippet generator
  const allConfigs = buildMcpConfigs({
    homeDir,
    profile: 'session-agent',
    namespace: 'sandbox-bot',
    useSignerd: true,
    rpc: BASE_SEPOLIA_PRESET.rpcs[0],
    chain: BASE_SEPOLIA_CHAIN_ID,
  });
  assert.deepEqual(
    Object.keys(allConfigs).sort(),
    ['claudeCode', 'claudeDesktop', 'cursor', 'vscode', 'windsurf'],
  );
  assert.equal(allConfigs.cursor.path, '~/.cursor/mcp.json');
  assert.equal(allConfigs.claudeDesktop.path, '~/Library/Application Support/Claude/claude_desktop_config.json');
  assert.equal(allConfigs.claudeCode.path, '.mcp.json');
  assert.match(allConfigs.claudeCode.cliCommand, /^claude mcp add blacksmith /);
  assert.equal(allConfigs.windsurf.path, '~/.codeium/windsurf/mcp_config.json');
  assert.equal(allConfigs.vscode.path, '.vscode/mcp.json');
  assert.equal(allConfigs.vscode.config.servers.blacksmith.type, 'stdio');
  assert.equal(allConfigs.vscode.config.servers.blacksmith.env.BLACKSMITH_CHAIN_ID, '84532');

  // Unified CLI `blacksmith-mcp init --non-interactive --chain base-sepolia --ide windsurf --json`
  let captured = '';
  const res = await runBlacksmithCli(
    [
      'init',
      '--non-interactive',
      '--home',
      homeDir,
      '--chain',
      'base-sepolia',
      '--template',
      'treasury-dca',
      '--recipients',
      RECIP,
      '--ide',
      'windsurf',
      '--json',
    ],
    { stdout: (s) => (captured += s), interactive: false },
  );
  assert.equal(res.exitCode, 0);
  const summary = JSON.parse(captured);
  assert.equal(summary.chainId, BASE_SEPOLIA_CHAIN_ID);
  assert.equal(summary.template, 'treasury-dca');
  assert.deepEqual(Object.keys(summary.mcpConfigs), ['windsurf']);
  assert.ok(summary.walkthrough);
  assert.equal(summary.walkthrough.chainId, BASE_SEPOLIA_CHAIN_ID);
  assert.equal(summary.walkthrough.budgetCapUsd, '$1.00');
  assert.match(summary.walkthrough.userOpHash, /^0x[0-9a-f]{64}$/);
  assert.match(summary.walkthrough.wysiwys.summaryHash, /^0x[0-9a-f]{64}$/);
  assert.ok(existsSync(summary.walkthroughFile));

  // Verify generated policy.json enforces $1 cap
  const polRaw = JSON.parse(readFileSync(summary.policyFile, 'utf8'));
  assert.equal(polRaw.max_native_wei, BASE_SEPOLIA_PRESET.nativeCapWei);
  assert.equal(polRaw.global_budget.max_usd_cents_per_op, 100);
  assert.equal(polRaw.require_dry_run_first, true);

  // Direct buildBaseSepoliaWalkthrough determinism
  const w1 = buildBaseSepoliaWalkthrough({ homeDir, senderAddress: SENDER, recipientAddress: RECIP });
  const w2 = buildBaseSepoliaWalkthrough({ homeDir, senderAddress: SENDER, recipientAddress: RECIP });
  assert.equal(w1.userOpHash, w2.userOpHash);
  assert.equal(w1.wysiwys.summaryHash, w2.wysiwys.summaryHash);

  for (const [name, flag] of [['keystore.json', '--generate-owner'], ['relayer.keystore.json', '--generate-relayer']]) {
    const path = join(homeDir, name);
    writeFileSync(path, 'original');
    await assert.rejects(
      () => runInit(['--non-interactive', '--home', homeDir, '--force', flag], { stdout: () => {}, interactive: false }),
      /Keystore already exists/,
    );
    assert.equal(readFileSync(path, 'utf8'), 'original');
  }

  // Invalid chain / IDE rejected cleanly
  await assert.rejects(
    () => runInit(['--non-interactive', '--home', homeDir, '--chain', 'mars-testnet'], { stdout: () => {}, interactive: false }),
    /Invalid --chain/i,
  );
  await assert.rejects(
    () => runInit(['--non-interactive', '--home', homeDir, '--ide', 'notepad'], { stdout: () => {}, interactive: false }),
    /Invalid --ide/i,
  );
});

// 2. Local companion server: CSRF, Origin, Host DNS-rebinding, Bearer auth & WYSIWYS approvals
test('Phase 12 companion server: localhost-only, auth/CSRF/origin guards, status, and WYSIWYS approval flow', async (t) => {
  const homeDir = mkTempDir(t);
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  t.after(() => {
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
  });

  // Refuse non-loopback bind
  await assert.rejects(
    () => startCompanionServer({ host: '0.0.0.0', port: 0, homeDir }),
    /refusing to bind to non-loopback host/i,
  );

  const { ksPath, pwPath } = writeOwnerKeystore(homeDir);
  const op1 = makeSampleOp(1n, 100_000_000_000_000n);
  const opHash1 = hashUserOp(op1, 1);
  const { record: rec1 } = enqueueApproval({
    userOpHash: opHash1,
    chainId: 1,
    op: op1,
    triggers: ['amount_threshold'],
    reason: 'Exceeds auto-allow threshold',
    homeDir,
  });

  const op2 = makeSampleOp(2n, 200_000_000_000_000n);
  const opHash2 = hashUserOp(op2, 1);
  const { record: rec2 } = enqueueApproval({
    userOpHash: opHash2,
    chainId: 1,
    op: op2,
    triggers: ['manual_review'],
    homeDir,
  });

  const srv = await startCompanionServer({
    port: 0,
    homeDir,
    expectedOwner: ANVIL_ADDR,
  });
  t.after(() => srv.close());

  // Health endpoint
  const health = await rawHttpRequest({ port: srv.port, path: '/health', headers: { host: `127.0.0.1:${srv.port}` } });
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);

  // DNS-rebinding Host header rejected (403)
  const badHost = await rawHttpRequest({
    port: srv.port,
    path: '/api/status',
    headers: { host: 'evil.attacker.test', authorization: `Bearer ${srv.authToken}` },
  });
  assert.equal(badHost.status, 403);

  // Missing / invalid Bearer token rejected (401)
  const noAuth = await rawHttpRequest({
    port: srv.port,
    path: '/api/status',
    headers: { host: `127.0.0.1:${srv.port}` },
  });
  assert.equal(noAuth.status, 401);

  const badAuth = await rawHttpRequest({
    port: srv.port,
    path: '/api/status',
    headers: { host: `127.0.0.1:${srv.port}`, authorization: 'Bearer wrong-token' },
  });
  assert.equal(badAuth.status, 401);

  // Cross-origin & Sec-Fetch-Site: cross-site rejected (403)
  const badOrigin = await rawHttpRequest({
    port: srv.port,
    path: '/api/status',
    headers: {
      host: `127.0.0.1:${srv.port}`,
      origin: 'https://evil.example',
      authorization: `Bearer ${srv.authToken}`,
    },
  });
  assert.equal(badOrigin.status, 403);

  const crossSite = await rawHttpRequest({
    port: srv.port,
    path: '/api/status',
    headers: {
      host: `127.0.0.1:${srv.port}`,
      'sec-fetch-site': 'cross-site',
      authorization: `Bearer ${srv.authToken}`,
    },
  });
  assert.equal(crossSite.status, 403);

  // Authenticated GET /api/status succeeds
  const statusRes = await rawHttpRequest({
    port: srv.port,
    path: '/api/status',
    headers: { host: `127.0.0.1:${srv.port}`, authorization: `Bearer ${srv.authToken}` },
  });
  assert.equal(statusRes.status, 200);
  assert.equal(statusRes.json.breaker.state, 'ARMED');
  assert.equal(statusRes.json.pendingApprovalsCount, 2);
  assert.equal(statusRes.json.csrfToken, srv.csrfToken);
  assert.ok(statusRes.json.globalBudget);
  assert.ok(statusRes.json.telemetry);
  assert.ok(statusRes.json.sessions);

  // GET /api/approvals?status=pending
  const listRes = await rawHttpRequest({
    port: srv.port,
    path: '/api/approvals?status=pending',
    headers: { host: `127.0.0.1:${srv.port}`, authorization: `Bearer ${srv.authToken}` },
  });
  assert.equal(listRes.status, 200);
  assert.equal(listRes.json.approvals.length, 2);

  // POST approve without CSRF token rejected (403)
  const noCsrf = await rawHttpRequest({
    port: srv.port,
    method: 'POST',
    path: `/api/approvals/${rec1.approval_id}/approve`,
    headers: {
      host: `127.0.0.1:${srv.port}`,
      authorization: `Bearer ${srv.authToken}`,
      'content-type': 'application/json',
    },
    body: { summaryHash: rec1.wysiwys_summary_hash, keystoreFile: ksPath, passwordFile: pwPath },
  });
  assert.equal(noCsrf.status, 403);

  // POST approve without summaryHash rejected (400)
  const noHash = await rawHttpRequest({
    port: srv.port,
    method: 'POST',
    path: `/api/approvals/${rec1.approval_id}/approve`,
    headers: {
      host: `127.0.0.1:${srv.port}`,
      authorization: `Bearer ${srv.authToken}`,
      'x-blacksmith-csrf': srv.csrfToken,
      'content-type': 'application/json',
    },
    body: { keystoreFile: ksPath, passwordFile: pwPath },
  });
  assert.equal(noHash.status, 400);

  // POST approve with tampered summaryHash rejected (409 WYSIWYS_TAMPER)
  const tamperedHash = await rawHttpRequest({
    port: srv.port,
    method: 'POST',
    path: `/api/approvals/${rec1.approval_id}/approve`,
    headers: {
      host: `127.0.0.1:${srv.port}`,
      authorization: `Bearer ${srv.authToken}`,
      'x-blacksmith-csrf': srv.csrfToken,
      'content-type': 'application/json',
    },
    body: {
      summaryHash: '0x' + 'ff'.repeat(32),
      keystoreFile: ksPath,
      passwordFile: pwPath,
    },
  });
  assert.equal(tamperedHash.status, 409);
  assert.match(tamperedHash.json.error, /WYSIWYS_TAMPER/);

  // POST approve with matching summaryHash + owner keystore succeeds (200)
  const okApprove = await rawHttpRequest({
    port: srv.port,
    method: 'POST',
    path: `/api/approvals/${rec1.approval_id}/approve`,
    headers: {
      host: `127.0.0.1:${srv.port}`,
      authorization: `Bearer ${srv.authToken}`,
      'x-blacksmith-csrf': srv.csrfToken,
      'content-type': 'application/json',
    },
    body: {
      summaryHash: rec1.wysiwys_summary_hash,
      keystoreFile: ksPath,
      passwordFile: pwPath,
      note: 'verified in companion',
    },
  });
  assert.equal(okApprove.status, 200);
  assert.equal(okApprove.json.approval.status, 'approved');
  assert.equal(okApprove.json.approval.decision.by, ANVIL_ADDR);

  // POST deny on second pending approval succeeds (200)
  const okDeny = await rawHttpRequest({
    port: srv.port,
    method: 'POST',
    path: `/api/approvals/${rec2.approval_id}/deny`,
    headers: {
      host: `127.0.0.1:${srv.port}`,
      authorization: `Bearer ${srv.authToken}`,
      'x-blacksmith-csrf': srv.csrfToken,
      'content-type': 'application/json',
    },
    body: {
      summaryHash: rec2.wysiwys_summary_hash,
      note: 'operator rejected',
    },
  });
  assert.equal(okDeny.status, 200);
  assert.equal(okDeny.json.approval.status, 'rejected');

  // GET /api/attestation returns verifiable bundle
  const attRes = await rawHttpRequest({
    port: srv.port,
    path: '/api/attestation',
    headers: { host: `127.0.0.1:${srv.port}`, authorization: `Bearer ${srv.authToken}` },
  });
  assert.equal(attRes.status, 200);
  const v = verifySafetyAttestation(attRes.json.attestation);
  assert.equal(v.ok, true);
});

// 3. Safety Attestation Bundles: generation, signing, offline verification & tamper detection
test('Phase 12 safety attestation: generate, owner-sign, offline verify, tamper fail-closed, CLI & MCP tool', async (t) => {
  const homeDir = mkTempDir(t);
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  const prevSock = process.env.BLACKSMITH_SIGNERD_SOCK;
  const prevVsock = process.env.BLACKSMITH_SIGNERD_VSOCK;
  process.env.BLACKSMITH_HOME = homeDir;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  delete process.env.BLACKSMITH_SIGNERD_SOCK;
  delete process.env.BLACKSMITH_SIGNERD_VSOCK;
  t.after(() => {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
    if (prevSock === undefined) delete process.env.BLACKSMITH_SIGNERD_SOCK;
    else process.env.BLACKSMITH_SIGNERD_SOCK = prevSock;
    if (prevVsock === undefined) delete process.env.BLACKSMITH_SIGNERD_VSOCK;
    else process.env.BLACKSMITH_SIGNERD_VSOCK = prevVsock;
  });

  const { ksPath, pwPath } = writeOwnerKeystore(homeDir);
  const policyFile = join(homeDir, 'policy.json');
  writeFileSync(
    policyFile,
    JSON.stringify({ version: 2, max_native_wei: '100000000000000000', require_signed_policy: true }, null, 2) + '\n',
    { mode: 0o600 },
  );
  chmodSync(policyFile, 0o600);

  // Sign policy.json with v2 integrity manifest
  const sigInfo = signPolicyFile({
    policyFile,
    keystoreFile: ksPath,
    passwordFile: pwPath,
    pinIntegrity: true,
  });
  assert.equal(sigInfo.version, 2);

  appendAuditEvent({ event: 'POLICY_LOADED', actor: 'test', decision: 'ALLOW', result: 'ok' }, { homeDir });
  recordTombstone({ address: SESSION_KEY, reason: 'rotation', homeDir });

  // Generate signed Safety Attestation Bundle
  const bundle = generateSafetyAttestation({
    homeDir,
    sign: true,
    keystoreFile: ksPath,
    passwordFile: pwPath,
  });

  assert.equal(bundle.payload.policy.hash, sigInfo.hash.toLowerCase());
  assert.equal(bundle.payload.integrity.sigVersion, 2);
  assert.equal(bundle.payload.integrity.verified, true);
  assert.equal(bundle.payload.audit.ok, true);
  assert.ok(bundle.payload.audit.count >= 2);
  assert.equal(bundle.payload.circuitBreaker.state, 'ARMED');
  assert.equal(bundle.payload.tombstones.revokedKeysCount, 1);
  assert.equal(bundle.payload.pagePin.versionHost, VERSION_HOST.toLowerCase());
  assert.equal(bundle.payload.pagePin.pageKeccak, PAGE_KECCAK.toLowerCase());

  // Offline verify (strict)
  const verified = verifySafetyAttestation(bundle, {
    expectedOwner: ANVIL_ADDR,
    expectedPolicyHash: sigInfo.hash,
    expectedManifestHash: sigInfo.manifestHash,
    requireSignedBundle: true,
    requireIntegrityV2: true,
    requireArmed: true,
    verifyFilesOnDisk: true,
  });
  assert.equal(verified.ok, true, verified.errors.join('; '));
  assert.equal(verified.signer, ANVIL_ADDR);
  assert.equal(verified.checks.bundleHashValid, true);
  assert.equal(verified.checks.signatureValid, true);
  assert.equal(verified.checks.diskFilesValid, true);

  // Tamper 1 field -> offline verifier rejects
  const tampered = JSON.parse(JSON.stringify(bundle));
  tampered.payload.tombstones.revokedKeysCount = 0;
  const tamperedRes = verifySafetyAttestation(tampered, { requireSignedBundle: true });
  assert.equal(tamperedRes.ok, false);
  assert.equal(tamperedRes.checks.bundleHashValid, false);

  // Wrong expectedOwner rejected
  const wrongOwner = verifySafetyAttestation(bundle, { expectedOwner: RECIP, requireSignedBundle: true });
  assert.equal(wrongOwner.ok, false);
  assert.equal(wrongOwner.checks.signatureValid, false);

  // Tripped breaker fails requireArmed
  tripBreaker({ reason: 'drill', rule: 'test_drill', homeDir });
  const trippedBundle = generateSafetyAttestation({ homeDir });
  assert.equal(trippedBundle.payload.circuitBreaker.state, 'TRIPPED');
  assert.equal(verifySafetyAttestation(trippedBundle, { requireArmed: true }).ok, false);
  assert.equal(verifySafetyAttestation(trippedBundle, { requireArmed: false }).ok, true);

  // CLI generate + verify round-trip
  const outPath = join(homeDir, 'attestation.json');
  const genCli = runAttestationCli(['generate', '--home', homeDir, '--out', outPath], { stdout: () => {} });
  assert.equal(genCli.exitCode, 0);
  let verifyOut = '';
  const verCli = runAttestationCli(['verify', outPath, '--json'], { stdout: (s) => (verifyOut += s) });
  assert.equal(verCli.exitCode, 0);
  assert.equal(JSON.parse(verifyOut).ok, true);

  // MCP tool `safety_attestation` generate + verify
  const toolGen = JSON.parse(await callTool('safety_attestation', { action: 'generate' }));
  const toolVer = JSON.parse(await callTool('safety_attestation', { action: 'verify', bundle: toolGen }));
  assert.equal(toolVer.ok, true);
});

// 4. TEE vsock Enclave transport: framing, mutual attestation quote validation & signerd IPC
test('Phase 12 TEE vsock transport: address parsing, fragmented framing, quote verification, and signerd IPC', async (t) => {
  // Address parsing
  assert.deepEqual(parseVsockAddress('16:5005'), { cid: 16, port: 5005, raw: '16:5005' });
  assert.deepEqual(parseVsockAddress('vsock://3:9000'), { cid: 3, port: 9000, raw: '3:9000' });
  assert.throws(() => parseVsockAddress('not-a-vsock'), /invalid address/i);
  assert.throws(() => parseVsockAddress('16:0'), /out of uint32 range/i);
  assert.throws(() => parseVsockAddress('5000000000:5005'), /out of uint32 range/i);

  // Binary framing under 1-byte fragmentation and coalesced frames
  const f1 = encodeVsockFrame(VSOCK_FRAME_TYPES.HELLO, { cid: 16, port: 5005, nonce: 'abc' });
  const f2 = encodeVsockFrame(VSOCK_FRAME_TYPES.RPC, { jsonrpc: '2.0', id: 1, method: 'ping' });
  const combined = Buffer.concat([f1, f2]);
  const received = [];
  let decodeErr = null;
  const push = createVsockFrameDecoder(
    (frame) => received.push(frame),
    (err) => (decodeErr = err),
  );
  for (let i = 0; i < combined.length; i++) {
    push(combined.subarray(i, i + 1));
  }
  assert.equal(decodeErr, null);
  assert.equal(received.length, 2);
  assert.equal(received[0].type, VSOCK_FRAME_TYPES.HELLO);
  assert.equal(received[1].type, VSOCK_FRAME_TYPES.RPC);
  assert.equal(received[1].payload.method, 'ping');

  // Bad magic rejected
  let badMagicErr = null;
  const badDecoder = createVsockFrameDecoder(
    () => {},
    (err) => (badMagicErr = err),
  );
  badDecoder(Buffer.from('NOPE010203040506', 'ascii'));
  assert.match(String(badMagicErr && badMagicErr.message), /invalid frame magic/i);

  // Quote build & verify
  const serverMeasurement = '0x' + 'aa'.repeat(32);
  const clientMeasurement = '0x' + 'bb'.repeat(32);
  const quote = buildAttestationQuote({
    teeType: 'nitro',
    measurement: serverMeasurement,
    nonce: 'nonce-123',
    cid: 16,
    port: 5005,
  });
  assert.equal(
    (
      await verifyAttestationQuote(quote, {
        expectedTeeType: 'nitro',
        expectedMeasurement: serverMeasurement,
        expectedNonce: 'nonce-123',
      })
    ).ok,
    true,
  );
  // Tampered quote rejected
  const badQuote = { ...quote, measurement: '0x' + 'cc'.repeat(32) };
  assert.equal((await verifyAttestationQuote(badQuote)).ok, false);
  // Custom hook rejection fails closed
  const hookReject = await verifyAttestationQuote(quote, {
    verifyQuoteHook: async () => ({ ok: false, error: 'PCR0 revoked' }),
  });
  assert.equal(hookReject.ok, false);
  assert.match(hookReject.error, /PCR0 revoked/);

  // End-to-end signerd + client over loopback-bridged vsock with mutual attestation
  const homeDir = mkTempDir(t);
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevVsock = process.env.BLACKSMITH_SIGNERD_VSOCK;
  process.env.BLACKSMITH_HOME = homeDir;
  t.after(() => {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevVsock === undefined) delete process.env.BLACKSMITH_SIGNERD_VSOCK;
    else process.env.BLACKSMITH_SIGNERD_VSOCK = prevVsock;
  });

  const authToken = 'vsock-test-secret-token';
  const sockPath = join(homeDir, 'signerd.sock');
  const base = { socketPath: sockPath, requireSignedPolicy: false, skipIntegrityCheck: true, vsock: '16:5005' };
  await assert.rejects(startSignerd(base), /separate nonempty/);
  await assert.rejects(startSignerd({ ...base, vsockToken: authToken }), /identity verifier/);
  const daemon = await startSignerd({
    ...base,
    vsockToken: authToken,
    vsock: '16:5005',
    vsockBridgePort: 0,
    vsockAttestation: {
      teeType: 'nitro',
      measurement: serverMeasurement,
      requireClientQuote: true,
      expectedClientMeasurement: clientMeasurement,
      verifyClientQuote: async (q) => q.teeType === 'nitro',
    },
  });
  t.after(() => daemon.close());

  assert.ok(daemon.vsock);
  assert.equal(daemon.vsock.cid, 16);
  assert.equal(daemon.vsock.port, 5005);
  assert.ok(daemon.vsock.bridgePort > 0);

  process.env.BLACKSMITH_SIGNERD_VSOCK = '16:5005';
  assert.equal(isSignerdConfigured(), true);

  const clientAuth = { vsockToken: authToken, verifyServerQuote: q => q.measurement === serverMeasurement,
    expectedServerMeasurement: serverMeasurement };
  // Successful attested RPC over vsock
  const ping = await signerdCall(
    'ping',
    {},
    {
      vsock: '16:5005',
      vsockBridgePort: daemon.vsock.bridgePort,
      ...clientAuth,
      clientTeeType: 'nitro',
      clientMeasurement,
      expectedServerTeeType: 'nitro',
      expectedServerMeasurement: serverMeasurement,
    },
  );
  assert.equal(ping.ok, true);

  await assert.rejects(signerdCall('keystore.unlock', {}, {
    vsock: '16:5005', vsockBridgePort: daemon.vsock.bridgePort,
    ...clientAuth, clientMeasurement, expectedServerMeasurement: serverMeasurement,
  }), /unavailable to vsock clients/);

  // Attestation generation RPC over vsock
  const att = await signerdCall(
    'attestation.generate',
    { includeFileHashes: false },
    {
      vsock: '16:5005',
      vsockBridgePort: daemon.vsock.bridgePort,
      ...clientAuth,
      clientMeasurement,
      expectedServerMeasurement: serverMeasurement,
    },
  );
  assert.equal(verifySafetyAttestation(att).ok, true);
  const disk = verifySafetyAttestation(att, { verifyFilesOnDisk: true });
  assert.equal(disk.ok, false);
  assert.equal(disk.checks.diskFilesValid, false);

  // Missing client quote rejected by server mutual attestation
  await assert.rejects(
    () =>
      signerdCall(
        'ping',
        {},
        {
          vsock: '16:5005',
          vsockBridgePort: daemon.vsock.bridgePort,
          ...clientAuth,
        },
      ),
    /ATTESTATION_FAILED/i,
  );

  // Wrong expected server measurement rejected by client
  await assert.rejects(
    () =>
      signerdCall(
        'ping',
        {},
        {
          vsock: '16:5005',
          vsockBridgePort: daemon.vsock.bridgePort,
          ...clientAuth,
          clientMeasurement,
          expectedServerMeasurement: '0x' + 'dd'.repeat(32),
        },
      ),
    /ATTESTATION_FAILED.*measurement/i,
  );

  // Wrong auth token rejected over vsock
  await assert.rejects(
    () =>
      signerdCall(
        'ping',
        {},
        {
          vsock: '16:5005',
          vsockBridgePort: daemon.vsock.bridgePort,
          ...clientAuth, vsockToken: 'wrong-token',
          clientMeasurement,
          expectedServerMeasurement: serverMeasurement,
        },
      ),
    /Unauthorized signerd client token/i,
  );
});
