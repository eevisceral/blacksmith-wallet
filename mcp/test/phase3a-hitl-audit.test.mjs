import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeExecute, encodeExecuteBatch, encodeTransfer, hashUserOp } from '../../onchain-ui/kernel.mjs';
import { setRpcUrl } from '../../onchain-ui/rpc.mjs';
import { parsePolicyDocument } from '../policy-schema.mjs';
import { policyCheck, policyEvaluate, signPolicyFile } from '../policy.mjs';
import {
  approvalIdForHash,
  approveRequest,
  getApproval,
  rejectRequest,
} from '../approvals.mjs';
import {
  GENESIS_HASH,
  appendAuditEvent,
  auditLogPath,
  exportAuditLog,
  verifyAuditChain,
} from '../audit.mjs';
import {
  keystoreLock,
  keystorePath,
  keystoreUnlock,
  relayerLock,
  relayerUnlock,
  withPasswordFile,
  writeKeystore,
  writeRelayerKeystore,
} from '../keystore.mjs';
import { sessionLock } from '../session.mjs';
import { signUserOp, submitUserOp } from '../aa-sign.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { runCli } from '../approve-cli.mjs';

const AA = '0x1111111111111111111111111111111111111111';
const DEST_A = '0x2222222222222222222222222222222222222222';
const DEST_B = '0x3333333333333333333333333333333333333333';
const DEST_C = '0x4444444444444444444444444444444444444444';
const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const ROUTER = '0x5555555555555555555555555555555555555555';

const OWNER_PRIV = Buffer.from('11'.repeat(32), 'hex');
const RELAYER_PRIV = Buffer.from('22'.repeat(32), 'hex');

function makeTempEnv() {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p3a-'));
  const prev = {
    BLACKSMITH_HOME: process.env.BLACKSMITH_HOME,
    BLACKSMITH_POLICY: process.env.BLACKSMITH_POLICY,
    BLACKSMITH_KEYSTORE: process.env.BLACKSMITH_KEYSTORE,
    BLACKSMITH_KEYSTORE_PASS_FILE: process.env.BLACKSMITH_KEYSTORE_PASS_FILE,
    BLACKSMITH_RELAYER_KEYSTORE: process.env.BLACKSMITH_RELAYER_KEYSTORE,
    BLACKSMITH_RELAYER_PASS_FILE: process.env.BLACKSMITH_RELAYER_PASS_FILE,
    BLACKSMITH_SIGNERD_SOCK: process.env.BLACKSMITH_SIGNERD_SOCK,
    BLACKSMITH_POLICY_OWNER: process.env.BLACKSMITH_POLICY_OWNER,
    BLACKSMITH_REQUIRE_SIGNED_POLICY: process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY,
  };
  process.env.BLACKSMITH_HOME = dir;
  delete process.env.BLACKSMITH_POLICY;
  delete process.env.BLACKSMITH_KEYSTORE;
  delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  delete process.env.BLACKSMITH_RELAYER_KEYSTORE;
  delete process.env.BLACKSMITH_RELAYER_PASS_FILE;
  delete process.env.BLACKSMITH_SIGNERD_SOCK;
  delete process.env.BLACKSMITH_POLICY_OWNER;
  delete process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY;

  const cleanup = () => {
    keystoreLock();
    relayerLock();
    sessionLock();
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    rmSync(dir, { recursive: true, force: true });
  };
  return { dir, cleanup };
}

function makeOp({
  nonce = 0n,
  callData = encodeExecute(DEST_A, 500n, '0x'),
  callGasLimit = 100_000n,
  verificationGasLimit = 100_000n,
  preVerificationGas = 50_000n,
  maxFeePerGas = 1n,
  maxPriorityFeePerGas = 1n,
} = {}) {
  return {
    sender: AA,
    nonce,
    initCode: '0x',
    callData,
    callGasLimit,
    verificationGasLimit,
    preVerificationGas,
    maxFeePerGas,
    maxPriorityFeePerGas,
    paymasterAndData: '0x',
    signature: '0x',
  };
}

function startMockRpc({ chainId = 1, nonce = 0n, txHash = '0x' + 'ab'.repeat(32) } = {}) {
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const msg = JSON.parse(body || '{}');
      calls.push(msg.method);
      let result = '0x0';
      if (msg.method === 'eth_chainId') {
        result = '0x' + chainId.toString(16);
      } else if (msg.method === 'eth_getBalance') {
        result = '0xde0b6b3a7640000';
      } else if (msg.method === 'eth_getCode') {
        result = '0x';
      } else if (msg.method === 'eth_call') {
        const to = String((msg.params && msg.params[0] && msg.params[0].to) || '').toLowerCase();
        const data = String((msg.params && msg.params[0] && msg.params[0].data) || '').toLowerCase();
        if (data.startsWith('0x70a08231')) {
          result = '0x' + '00'.repeat(32);
        } else if (data.startsWith('0x35567e1a')) {
          result = '0x' + BigInt(nonce).toString(16).padStart(64, '0');
        } else if (to === AA.toLowerCase()) {
          result = '0x';
        } else {
          result = '0x';
        }
      } else if (msg.method === 'eth_getTransactionCount') {
        result = '0x1';
      } else if (msg.method === 'eth_getBlockByNumber') {
        result = { baseFeePerGas: '0x3b9aca00' };
      } else if (msg.method === 'eth_estimateGas') {
        result = '0x30d40';
      } else if (msg.method === 'eth_sendRawTransaction') {
        result = txHash;
      } else if (msg.method === 'debug_traceCall' || msg.method === 'eth_simulateV1') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        calls,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

function captureCli(argv) {
  let out = '';
  let err = '';
  return runCli(argv, {
    stdout: { write: (s) => (out += s) },
    stderr: { write: (s) => (err += s) },
  }).then((code) => ({ code, out, err }));
}

test('Policy Engine v2 tri-state routing: ALLOW / APPROVE / DENY across thresholds, tiers, and selectors', () => {
  const pol = parsePolicyDocument({
    version: 2,
    allow_recipients: [DEST_A, USDC],
    max_native_wei: '5000000',
    max_erc20: { [USDC]: '10000' },
    require_approval_above: {
      native_wei: '1000000',
      erc20: { [USDC]: '2000' },
    },
    approval_ttl_seconds: 600,
    recipient_tiers: [
      { name: 'small-auto', addresses: [DEST_A], require_approval_above: '400000' },
      { name: 'treasury-hitl', addresses: [DEST_B], action: 'approve' },
      { name: 'blocked-tier', addresses: [DEST_C], action: 'deny' },
    ],
    contracts: {
      [ROUTER]: {
        selectors: {
          '0x12345678': { action: 'allow' },
          '0xabcdef01': { action: 'approve' },
          '0xdeadbeef': { action: 'deny' },
        },
      },
    },
  });

  // 1. Below all thresholds -> ALLOW (prefund = 250_000 * 1 = 250_000, value = 100 -> native = 250_100)
  const smallOp = makeOp({ callData: encodeExecute(DEST_A, 100n, '0x') });
  assert.equal(policyEvaluate(smallOp, pol).action, 'ALLOW');
  assert.equal(policyCheck(smallOp, pol), '');

  // 2. Above tier threshold (400_000) -> APPROVE; policyCheck is fail-closed unless approved:true
  const tierApproveOp = makeOp({ callData: encodeExecute(DEST_A, 500_000n, '0x') });
  const tierEv = policyEvaluate(tierApproveOp, pol);
  assert.equal(tierEv.action, 'APPROVE');
  assert.match(tierEv.reason, /tier "small-auto"/);
  assert.match(policyCheck(tierApproveOp, pol), /requires human approval/);
  assert.equal(policyCheck(tierApproveOp, pol, { approved: true }), '');

  // 3. Above top-level native threshold (1_000_000) but below max_native_wei (5_000_000) -> APPROVE
  const topApproveOp = makeOp({ callData: encodeExecute(DEST_A, 1_500_000n, '0x') });
  const topEv = policyEvaluate(topApproveOp, pol);
  assert.equal(topEv.action, 'APPROVE');
  assert.match(topEv.reason, /require_approval_above\.native_wei/);

  // 4. Above hard max_native_wei -> DENY
  const hardDenyOp = makeOp({ callData: encodeExecute(DEST_A, 6_000_000n, '0x') });
  assert.equal(policyEvaluate(hardDenyOp, pol).action, 'DENY');

  // 5. ERC-20 above require_approval_above.erc20 (2000) -> APPROVE; above max_erc20 (10000) -> DENY
  const ercApprove = makeOp({ callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 3000n)) });
  assert.equal(policyEvaluate(ercApprove, pol).action, 'APPROVE');
  const ercDeny = makeOp({ callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 20_000n)) });
  assert.equal(policyEvaluate(ercDeny, pol).action, 'DENY');

  // 6. Tier action: approve vs deny
  const bOp = makeOp({ callData: encodeExecute(DEST_B, 10n, '0x') });
  assert.equal(policyEvaluate(bOp, pol).action, 'APPROVE');
  const cOp = makeOp({ callData: encodeExecute(DEST_C, 10n, '0x') });
  assert.equal(policyEvaluate(cOp, pol).action, 'DENY');

  // 7. Selector action: allow / approve / deny
  const selAllow = makeOp({ callData: encodeExecute(ROUTER, 0n, '0x12345678') });
  const selApprove = makeOp({ callData: encodeExecute(ROUTER, 0n, '0xabcdef01') });
  const selDeny = makeOp({ callData: encodeExecute(ROUTER, 0n, '0xdeadbeef') });
  assert.equal(policyEvaluate(selAllow, pol).action, 'ALLOW');
  assert.equal(policyEvaluate(selApprove, pol).action, 'APPROVE');
  assert.equal(policyEvaluate(selDeny, pol).action, 'DENY');

  // 8. DENY overrides APPROVE in a batch
  const batchMixed = makeOp({
    callData: encodeExecuteBatch([
      { to: ROUTER, value: 0n, data: '0xabcdef01' },
      { to: ROUTER, value: 0n, data: '0xdeadbeef' },
    ]),
  });
  assert.equal(policyEvaluate(batchMixed, pol).action, 'DENY');

  // 9. Invalid action value fails closed at schema parse
  assert.throws(
    () =>
      parsePolicyDocument({
        version: 2,
        allow_recipients: [DEST_A],
        max_native_wei: '1000',
        recipient_tiers: [{ addresses: [DEST_A], action: 'maybe' }],
      }),
    /must be allow, approve, or deny/,
  );
});

test('HITL approval lifecycle: enqueue, approve (keystore + cosigner hook), reject, expiry, and no-replay', async () => {
  const { dir, cleanup } = makeTempEnv();
  const rpc = await startMockRpc({ chainId: 1, nonce: 0n });
  try {
    setRpcUrl(rpc.url, []);

    const passFile = join(dir, 'owner.pass');
    writeFileSync(passFile, 'owner-secret-pass\n', { mode: 0o600 });
    chmodSync(passFile, 0o600);
    process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
    const ownerKs = writeKeystore(OWNER_PRIV, 'owner-secret-pass');
    keystoreUnlock();

    const relPassFile = join(dir, 'relayer.pass');
    writeFileSync(relPassFile, 'relayer-secret-pass\n', { mode: 0o600 });
    chmodSync(relPassFile, 0o600);
    process.env.BLACKSMITH_RELAYER_PASS_FILE = relPassFile;
    writeRelayerKeystore(RELAYER_PRIV, 'relayer-secret-pass');
    relayerUnlock();

    const policyFile = join(dir, 'policy.json');
    writeFileSync(
      policyFile,
      JSON.stringify({
        version: 2,
        allow_recipients: [DEST_A, DEST_B],
        max_native_wei: '5000000',
        require_approval_above: { native_wei: '500000' },
        approval_ttl_seconds: 300,
        require_dry_run_first: true,
      }),
      { mode: 0o600 },
    );

    const t0 = 1_700_000_000_000;
    const op = makeOp({ nonce: 0n, callData: encodeExecute(DEST_A, 1_000_000n, '0x') });
    const expectedHash = hashUserOp(op, 1);

    // 1. First signUserOp returns pending_approval without signing
    const pending = await signUserOp(op, { chainId: 1, now: t0, skipSimulation: true });
    assert.equal(pending.status, 'pending_approval');
    assert.equal(pending.approval_id, approvalIdForHash(expectedHash));
    assert.equal(pending.userOpHash, expectedHash);
    assert.equal(pending.expires_at, t0 + 300_000);

    // Idempotent second call returns same pending approval_id
    const pending2 = await signUserOp(op, { chainId: 1, now: t0 + 1000, skipSimulation: true });
    assert.equal(pending2.status, 'pending_approval');
    assert.equal(pending2.approval_id, pending.approval_id);

    // Inspect persisted record
    const rec = getApproval(pending.approval_id, { now: t0 + 2000 });
    assert.equal(rec.status, 'pending');
    assert.equal(rec.decoded_calls.length, 1);
    assert.equal(rec.decoded_calls[0].kind, 'native_transfer');
    assert.equal(rec.decoded_calls[0].to, DEST_A.toLowerCase());

    // Wrong signer / forged signature is rejected
    await assert.rejects(
      () =>
        approveRequest(pending.approval_id, {
          approver: ownerKs.address,
          signature: '0x' + '11'.repeat(65),
          now: t0 + 3000,
        }),
      /verification failed/i,
    );

    // 2. Owner approves using owner keystore
    const approved = await withPasswordFile((pw) =>
      approveRequest(pending.approval_id, {
        keystoreFile: keystorePath(),
        passwordFile: pw,
        note: 'verified payroll',
        now: t0 + 5000,
      }),
    );
    assert.equal(approved.status, 'approved');
    assert.equal(approved.decision.by, ownerKs.address.toLowerCase());
    assert.equal(approved.decision.method, 'owner-keystore');

    // 3. signUserOp succeeds ONCE and consumes the approval
    const signed = await signUserOp(op, { chainId: 1, now: t0 + 10_000, skipSimulation: true });
    assert.equal(signed.status, 'signed');
    assert.equal(signed.approval_id, pending.approval_id);
    assert.equal(signed.userOpHash, expectedHash);
    assert.equal(getApproval(pending.approval_id, { now: t0 + 11_000 }).status, 'consumed');

    // 4. Replay of signUserOp with same userOpHash is BLOCKED
    await assert.rejects(
      () => signUserOp(op, { chainId: 1, now: t0 + 12_000, skipSimulation: true }),
      /already consumed|replay blocked/i,
    );

    // 5. Dry-run + single live submit succeeds; second live submit is BLOCKED (no replay)
    const dry = await submitUserOp(signed.op, { chain: 1, live: false, skipSimulation: true });
    assert.equal(dry.dry_run, true);
    const live1 = await submitUserOp(signed.op, { chain: 1, live: true, exclusiveRpc: true, skipSimulation: true });
    assert.equal(live1.live, true);
    assert.equal(live1.approval_id, pending.approval_id);
    await assert.rejects(
      () => submitUserOp(signed.op, { chain: 1, live: true, exclusiveRpc: true, skipSimulation: true }),
      /already used for a live submission|replay blocked/i,
    );

    // 6. Reject flow: rejected approval blocks signing
    const opReject = makeOp({ nonce: 1n, callData: encodeExecute(DEST_A, 1_100_000n, '0x') });
    const pRej = await signUserOp(opReject, { chainId: 1, now: t0, skipSimulation: true });
    assert.equal(pRej.status, 'pending_approval');
    const rej = rejectRequest(pRej.approval_id, { approver: 'alice', note: 'unexpected amount', now: t0 + 1000 });
    assert.equal(rej.status, 'rejected');
    await assert.rejects(
      () => signUserOp(opReject, { chainId: 1, now: t0 + 2000, skipSimulation: true }),
      /rejected/i,
    );

    // 7. Expiry flow: expired approval cannot be approved or signed
    const opExp = makeOp({ nonce: 2n, callData: encodeExecute(DEST_B, 1_200_000n, '0x') });
    const pExp = await signUserOp(opExp, { chainId: 1, now: t0, skipSimulation: true });
    assert.equal(getApproval(pExp.approval_id, { now: t0 + 400_000 }).status, 'expired');
    await assert.rejects(
      () =>
        approveRequest(pExp.approval_id, {
          cosigner: async () => ({ signer: 'passkey:yubikey-1', verified: true, method: 'webauthn-passkey' }),
          now: t0 + 400_000,
        }),
      /expired/i,
    );

    // 8. Hardware / passkey co-signer hook approval
    const opPasskey = makeOp({ nonce: 3n, callData: encodeExecute(DEST_B, 900_000n, '0x') });
    const pPk = await signUserOp(opPasskey, { chainId: 1, now: t0, skipSimulation: true });
    const pkApproved = await approveRequest(pPk.approval_id, {
      now: t0 + 1000,
      cosigner: async ({ approvalId, digest }) => {
        assert.equal(approvalId, pPk.approval_id);
        assert.match(digest, /^0x[0-9a-f]{64}$/);
        return { signer: 'passkey:touchid-01', verified: true, method: 'webauthn-passkey', attestation: 'att-xyz' };
      },
    });
    assert.equal(pkApproved.status, 'approved');
    assert.equal(pkApproved.decision.method, 'webauthn-passkey');
    const pkSigned = await signUserOp(opPasskey, { chainId: 1, now: t0 + 2000, skipSimulation: true });
    assert.equal(pkSigned.status, 'signed');

    // Audit chain remained 100% valid across the entire lifecycle
    const verify = verifyAuditChain();
    assert.equal(verify.ok, true);
    assert.ok(verify.count >= 10);
  } finally {
    await rpc.close();
    cleanup();
  }
});

test('signerd IPC + approve-cli.mjs end-to-end approval, rejection, and audit commands', async () => {
  const { dir, cleanup } = makeTempEnv();
  const rpc = await startMockRpc({ chainId: 1, nonce: 0n });
  let daemon = null;
  try {
    const passFile = join(dir, 'owner.pass');
    writeFileSync(passFile, 'daemon-owner-pass\n', { mode: 0o600 });
    chmodSync(passFile, 0o600);
    process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
    const ownerKs = writeKeystore(OWNER_PRIV, 'daemon-owner-pass');

    const policyFile = join(dir, 'policy.json');
    writeFileSync(
      policyFile,
      JSON.stringify({
        version: 2,
        allow_recipients: [DEST_A],
        max_native_wei: '5000000',
        require_approval_above: { native_wei: '500000' },
        require_signed_policy: true,
      }),
      { mode: 0o600 },
    );
    withPasswordFile((pw) => signPolicyFile({ policyFile, keystoreFile: keystorePath(), passwordFile: pw }), 'daemon-owner-pass');

    const sockPath = join(dir, 'signerd.sock');
    daemon = await startSignerd({ socketPath: sockPath, requireSignedPolicy: true, expectedOwner: ownerKs.address });
    process.env.BLACKSMITH_SIGNERD_SOCK = sockPath;

    await signerdCall('keystore.unlock', { role: 'owner' });

    const op = makeOp({ nonce: 0n, callData: encodeExecute(DEST_A, 1_000_000n, '0x') });
    const res1 = await signerdCall('userop.sign', { userOp: op, chain: 1, rpc: rpc.url });
    assert.equal(res1.status, 'pending_approval');
    assert.match(res1.approval_id, /^apr_[0-9a-f]{16}$/);

    // CLI list over signerd IPC
    const cliList = await captureCli(['list', '--status', 'pending', '--json', '--signerd', sockPath]);
    assert.equal(cliList.code, 0);
    const listed = JSON.parse(cliList.out);
    assert.equal(listed.length, 1);
    assert.equal(listed[0].approval_id, res1.approval_id);

    // CLI inspect over signerd IPC
    const cliInspect = await captureCli(['inspect', res1.approval_id, '--json', '--signerd', sockPath]);
    assert.equal(cliInspect.code, 0);
    const inspected = JSON.parse(cliInspect.out);
    assert.equal(inspected.approval_id, res1.approval_id);
    assert.match(inspected.digest, /^0x[0-9a-f]{64}$/);

    // CLI approve over signerd IPC using unlocked owner keystore inside signerd
    const cliApprove = await captureCli(['approve', res1.approval_id, '--note', 'approved in cli', '--json', '--signerd', sockPath]);
    assert.equal(cliApprove.code, 0);
    const approvedRec = JSON.parse(cliApprove.out);
    assert.equal(approvedRec.status, 'approved');
    assert.equal(approvedRec.decision.by, ownerKs.address.toLowerCase());

    // Now userop.sign via signerd succeeds once
    const res2 = await signerdCall('userop.sign', { userOp: op, chain: 1, rpc: rpc.url });
    assert.equal(res2.status, 'signed');
    assert.equal(res2.approval_id, res1.approval_id);

    // Second userop.sign via signerd is blocked (no replay)
    await assert.rejects(
      () => signerdCall('userop.sign', { userOp: op, chain: 1, rpc: rpc.url }),
      /already consumed|replay blocked/i,
    );

    // CLI audit verify + CSV export over signerd IPC
    const cliVerify = await captureCli(['audit', 'verify', '--json', '--signerd', sockPath]);
    assert.equal(cliVerify.code, 0);
    const verified = JSON.parse(cliVerify.out);
    assert.equal(verified.ok, true);
    assert.ok(verified.count >= 5);

    const cliCsv = await captureCli(['audit', 'export', '--format', 'csv', '--signerd', sockPath]);
    assert.equal(cliCsv.code, 0);
    assert.match(cliCsv.out, /^seq,ts,iso_time,event,chain_id,/);
    assert.match(cliCsv.out, /APPROVAL_ENQUEUE/);
    assert.match(cliCsv.out, /APPROVAL_APPROVED/);
    assert.match(cliCsv.out, /APPROVAL_CONSUMED/);
    assert.match(cliCsv.out, /SIGN_ALLOW/);

    // CLI --cosigner-cmd local hook + reject flow
    const op2 = makeOp({ nonce: 1n, callData: encodeExecute(DEST_A, 1_100_000n, '0x') });
    const resPending2 = await signerdCall('userop.sign', { userOp: op2, chain: 1, rpc: rpc.url });
    assert.equal(resPending2.status, 'pending_approval');
    const cliCosign = await captureCli([
      'approve',
      resPending2.approval_id,
      '--local',
      '--cosigner-cmd',
      `node -e 'console.log(JSON.stringify({signer:"hardware:ledger-01",verified:true,method:"ledger-cosigner"}))'`,
      '--json',
    ]);
    assert.equal(cliCosign.code, 0);
    const cosignedRec = JSON.parse(cliCosign.out);
    assert.equal(cosignedRec.status, 'approved');
    assert.equal(cosignedRec.decision.method, 'ledger-cosigner');

    const op3 = makeOp({ nonce: 2n, callData: encodeExecute(DEST_A, 1_200_000n, '0x') });
    const resPending3 = await signerdCall('userop.sign', { userOp: op3, chain: 1, rpc: rpc.url });
    const cliReject = await captureCli(['reject', resPending3.approval_id, '--note', 'denied by operator', '--json', '--signerd', sockPath]);
    assert.equal(cliReject.code, 0);
    assert.equal(JSON.parse(cliReject.out).status, 'rejected');
  } finally {
    if (daemon) await daemon.close();
    await rpc.close();
    cleanup();
  }
});

test('Audit ledger: SHA-256 hash chain, secret redaction, tamper detection, and JSON/CSV export', async () => {
  const { dir, cleanup } = makeTempEnv();
  try {
    const e1 = appendAuditEvent(
      {
        event: 'POLICY_DECISION',
        chain_id: 1,
        account: AA,
        user_op_hash: '0x' + 'aa'.repeat(32),
        actor: 'session:0x1234',
        decision: 'ALLOW',
        result: 'ok',
        details: {
          note: 'normal transfer, with "quotes"',
          passphrase: 'super-secret-password',
          private_key: '0x' + '99'.repeat(32),
          signature: '0x' + '88'.repeat(65),
          raw_blob: '0x' + '77'.repeat(65),
        },
      },
      { homeDir: dir, now: 1_700_000_000_000 },
    );
    assert.equal(e1.seq, 1);
    assert.equal(e1.prev_hash, GENESIS_HASH);
    assert.match(e1.entry_hash, /^0x[0-9a-f]{64}$/);

    const e2 = appendAuditEvent(
      {
        event: 'SIGN_ALLOW',
        chain_id: 1,
        account: AA,
        user_op_hash: '0x' + 'aa'.repeat(32),
        actor: 'session:0x1234',
        decision: 'ALLOW',
        result: 'ok',
        details: { signer: 'session' },
      },
      { homeDir: dir, now: 1_700_000_001_000 },
    );
    assert.equal(e2.seq, 2);
    assert.equal(e2.prev_hash, e1.entry_hash);

    const e3 = appendAuditEvent(
      {
        event: 'SUBMIT_LIVE',
        chain_id: 1,
        account: AA,
        user_op_hash: '0x' + 'aa'.repeat(32),
        tx_hash: '0x' + 'bb'.repeat(32),
        actor: 'relayer:0x5678',
        decision: 'ALLOW',
        result: 'ok',
      },
      { homeDir: dir, now: 1_700_000_002_000 },
    );
    assert.equal(e3.seq, 3);
    assert.equal(e3.prev_hash, e2.entry_hash);

    // Secrets and raw signatures must NEVER appear in audit.jsonl
    const rawLog = readFileSync(auditLogPath(dir), 'utf8');
    assert.ok(!rawLog.includes('super-secret-password'));
    assert.ok(!rawLog.includes('99'.repeat(32)));
    assert.ok(!rawLog.includes('88'.repeat(65)));
    assert.ok(!rawLog.includes('77'.repeat(65)));
    assert.ok(rawLog.includes('[REDACTED_SIGNATURE]'));

    // Clean chain verifies OK
    const okRes = verifyAuditChain({ homeDir: dir });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.count, 3);
    assert.equal(okRes.headHash, e3.entry_hash);

    // JSON & CSV export
    const jsonOut = exportAuditLog({ homeDir: dir, format: 'json' });
    const parsedJson = JSON.parse(jsonOut);
    assert.equal(parsedJson.length, 3);
    assert.equal(parsedJson[2].tx_hash, '0x' + 'bb'.repeat(32));

    const csvOut = exportAuditLog({ homeDir: dir, format: 'csv' });
    const csvLines = csvOut.trim().split('\n');
    assert.equal(csvLines.length, 4);
    assert.ok(csvLines[1].includes('""note"":""normal transfer, with \\""quotes\\""""'), 'CSV must escape embedded quotes per RFC 4180');

    // Tamper test 1: 1-byte modification in entry #2
    const tampered1 = rawLog.replace('"signer":"session"', '"signer":"owner  "');
    const tamperFile1 = join(dir, 'audit-tamper1.jsonl');
    writeFileSync(tamperFile1, tampered1);
    const bad1 = verifyAuditChain({ filePath: tamperFile1 });
    assert.equal(bad1.ok, false);
    assert.equal(bad1.failedAtSeq, 2);
    assert.match(bad1.error, /entry_hash mismatch/i);

    // CLI audit verify exits 1 on tampered file
    const cliBad = await captureCli(['audit', 'verify', '--local', '--file', tamperFile1]);
    assert.equal(cliBad.code, 1);
    assert.match(cliBad.err, /FAILED/i);

    // Tamper test 2: deleting middle entry breaks seq & prev_hash chain
    const lines = rawLog.trim().split('\n');
    const tamperFile2 = join(dir, 'audit-tamper2.jsonl');
    writeFileSync(tamperFile2, [lines[0], lines[2]].join('\n') + '\n');
    const bad2 = verifyAuditChain({ filePath: tamperFile2 });
    assert.equal(bad2.ok, false);
    assert.equal(bad2.failedAtSeq, 2);
    assert.match(bad2.error, /expected seq 2/i);

    // Tamper test 3: corrupt JSON line
    const tamperFile3 = join(dir, 'audit-tamper3.jsonl');
    writeFileSync(tamperFile3, lines[0] + '\n{not-json\n');
    const bad3 = verifyAuditChain({ filePath: tamperFile3 });
    assert.equal(bad3.ok, false);
    assert.match(bad3.error, /invalid JSON/i);
  } finally {
    cleanup();
  }
});
