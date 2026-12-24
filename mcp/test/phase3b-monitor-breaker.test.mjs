import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer as createHttpServer } from 'node:http';
import { chmodSync, existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  SESSION_KEY_VALIDATOR,
  encodeExecute,
} from '../../onchain-ui/kernel.mjs';
import { setRpcUrl } from '../../onchain-ui/rpc.mjs';
import {
  BREAKER_STATES,
  breakerPath,
  breakerResetDigest,
  checkBreakerGate,
  dispatchWebhookAlert,
  evaluateAnomalies,
  getBreakerState,
  resetBreaker,
  sanitizeWebhookPayload,
  throttleBreaker,
  tripBreaker,
} from '../monitor.mjs';
import { appendAuditEvent, readAuditLog, verifyAuditChain } from '../audit.mjs';
import { approveRequest } from '../approvals.mjs';
import { appendLedgerRecord } from '../spend-ledger.mjs';
import {
  keystoreLock,
  keystorePath,
  keystoreUnlock,
  relayerLock,
  relayerUnlock,
  unlockedOwner,
  unlockedRelayer,
  writeKeystore,
  writeRelayerKeystore,
} from '../keystore.mjs';
import {
  PERPETUAL_VALID_UNTIL,
  reconcileSessions,
  sessionCreate,
  sessionListLocal,
  sessionLock,
  sessionStatus,
  sessionUnlock,
  unlockedSession,
} from '../session.mjs';
import { sessionMerkle } from '../session-merkle.mjs';
import { signUserOp, submitUserOp } from '../aa-sign.mjs';
import { signPolicyFile } from '../policy.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { runCli as runPanicCli } from '../panic-cli.mjs';
import { castSign } from '../cast-sign.mjs';
import { privateToAddress } from '../eth-crypto.mjs';

const OWNER_PRIV = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const OWNER_ADDR = privateToAddress(OWNER_PRIV);
const RELAYER_PRIV = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const OTHER_PRIV = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const OTHER_ADDR = privateToAddress(OTHER_PRIV);
const AA = '0x2222222222222222222222222222222222222222';
const DEST = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const BAD_DEST = '0x9999999999999999999999999999999999999999';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

function setupHome(policyObj = null) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p3b-'));
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_KEYSTORE = join(dir, 'keystore.json');
  process.env.BLACKSMITH_RELAYER_KEYSTORE = join(dir, 'relayer.keystore.json');
  process.env.BLACKSMITH_SESSIONS = join(dir, 'sessions.json');
  process.env.BLACKSMITH_POLICY = join(dir, 'policy.json');
  delete process.env.BLACKSMITH_SIGNERD_SOCK;
  delete process.env.BLACKSMITH_ALERT_WEBHOOK_URL;

  const passFile = join(dir, 'passphrase');
  writeFileSync(passFile, 'phase3b-pass\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;

  const otherPass = join(dir, 'other-pass');
  writeFileSync(otherPass, 'other-pass\n', { mode: 0o600 });
  chmodSync(otherPass, 0o600);
  const otherKs = join(dir, 'other.keystore.json');

  writeKeystore(OWNER_PRIV, 'phase3b-pass', process.env.BLACKSMITH_KEYSTORE);
  writeRelayerKeystore(RELAYER_PRIV, 'phase3b-pass', process.env.BLACKSMITH_RELAYER_KEYSTORE);
  writeKeystore(OTHER_PRIV, 'other-pass', otherKs);

  if (policyObj) {
    writeFileSync(process.env.BLACKSMITH_POLICY, JSON.stringify(policyObj, null, 2) + '\n', { mode: 0o600 });
  }
  keystoreLock();
  relayerLock();
  sessionLock();
  return { dir, passFile, otherKs, otherPass };
}

function makeNativeOp(to = DEST, value = 1000n, nonce = 0n) {
  return {
    sender: AA,
    nonce,
    initCode: '0x',
    callData: encodeExecute(to, value, '0x'),
    callGasLimit: 100_000n,
    verificationGasLimit: 150_000n,
    preVerificationGas: 50_000n,
    maxFeePerGas: 1_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: '0x',
  };
}

function startMockRpc(chainId = 1, handlers = {}) {
  return new Promise((resolve) => {
    const srv = createHttpServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const msg = JSON.parse(body || '{}');
        let result = '0x';
        if (msg.method === 'eth_chainId') result = '0x' + chainId.toString(16);
        else if (msg.method === 'eth_getCode') result = '0x';
        else if (msg.method === 'eth_call' && typeof handlers.eth_call === 'function') {
          result = handlers.eth_call(msg.params);
        } else if (typeof handlers[msg.method] === 'function') {
          result = handlers[msg.method](msg.params);
        }
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id ?? 1, result }));
      });
    });
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}

function encodeUintWord(n) {
  return BigInt(n).toString(16).padStart(64, '0');
}

function encodeSessionDataResponse({ merkleRoot, validAfter, validUntil, paymaster = '0x' + '00'.repeat(20), nonce = 1n }) {
  return (
    '0x' +
    String(merkleRoot).replace(/^0x/i, '').padStart(64, '0') +
    encodeUintWord(validAfter) +
    encodeUintWord(validUntil) +
    String(paymaster).replace(/^0x/i, '').padStart(64, '0') +
    encodeUintWord(nonce)
  );
}

test('breaker state machine: ARMED -> THROTTLED -> TRIPPED -> owner-only RESET with audit trail', async () => {
  const { dir, passFile, otherKs, otherPass } = setupHome();

  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.ARMED);

  const t0 = 1_700_000_000_000;
  const throttled = throttleBreaker({
    reason: '2 policy denials in 300s',
    rule: 'repeated_policy_denials',
    cooldownSeconds: 30,
    now: t0,
    homeDir: dir,
  });
  assert.equal(throttled.state, BREAKER_STATES.THROTTLED);
  assert.equal(throttled.cooldown_until, t0 + 30_000);
  assert.equal(existsSync(breakerPath(dir)), true);

  // Cooldown blocks while now < cooldown_until
  const gateDuringCd = checkBreakerGate({ now: t0 + 5_000, homeDir: dir });
  assert.equal(gateDuringCd.allowed, false);
  assert.match(gateDuringCd.error, /THROTTLED.*Cooldown active/i);

  // After cooldown, THROTTLED escalates to HITL APPROVE
  const gateAfterCd = checkBreakerGate({ now: t0 + 35_000, homeDir: dir });
  assert.equal(gateAfterCd.allowed, true);
  assert.equal(gateAfterCd.escalateToApprove, true);
  assert.match(gateAfterCd.trigger, /THROTTLED/);

  // Transition THROTTLED -> TRIPPED
  const tripped = tripBreaker({
    reason: '3 policy denials in 300s',
    rule: 'repeated_policy_denials',
    now: t0 + 40_000,
    homeDir: dir,
  });
  assert.equal(tripped.state, BREAKER_STATES.TRIPPED);

  // THROTTLED cannot downgrade TRIPPED
  const stillTripped = throttleBreaker({ reason: 'should not downgrade', now: t0 + 45_000, homeDir: dir });
  assert.equal(stillTripped.state, BREAKER_STATES.TRIPPED);

  // Unauthenticated reset fails closed
  await assert.rejects(() => resetBreaker({ homeDir: dir }), /owner-only reset requires/i);

  // Non-owner signature fails closed
  const digest = breakerResetDigest(tripped);
  const badSig = castSign(otherKs, otherPass, digest, { personal: true });
  await assert.rejects(
    () => resetBreaker({ approver: OTHER_ADDR, expectedOwner: OWNER_ADDR, signature: badSig, homeDir: dir }),
    /does not match expected owner/i,
  );

  // Owner keystore reset succeeds and returns to ARMED
  const armed = await resetBreaker({
    keystoreFile: keystorePath(),
    passwordFile: passFile,
    expectedOwner: OWNER_ADDR,
    note: 'verified incident resolved',
    now: t0 + 50_000,
    homeDir: dir,
  });
  assert.equal(armed.state, BREAKER_STATES.ARMED);
  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.ARMED);

  // Corrupt breaker.json fails closed as TRIPPED
  writeFileSync(breakerPath(dir), '{not-valid-json', { mode: 0o600 });
  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.TRIPPED);

  // Audit chain is valid and recorded every transition
  const check = verifyAuditChain({ homeDir: dir });
  assert.equal(check.ok, true);
  const events = readAuditLog({ homeDir: dir }).map((e) => e.event);
  assert.ok(events.includes('BREAKER_THROTTLED'));
  assert.ok(events.includes('BREAKER_TRIPPED'));
  assert.ok(events.includes('BREAKER_RESET'));
});

test('anomaly detection triggers: policy denials, consecutive reverts, velocity spikes, and new-recipient bursts', () => {
  const t0 = 1_700_001_000_000;

  // 1. Repeated policy denials: 2 -> THROTTLED, 3 -> TRIPPED
  {
    const { dir } = setupHome();
    const policy = {
      circuit_breaker: {
        enabled: true,
        denial_window_seconds: 300,
        throttle_policy_denials: 2,
        max_policy_denials: 3,
        throttle_cooldown_seconds: 30,
      },
    };
    appendAuditEvent({ event: 'SIGN_DENY', decision: 'DENY', result: 'denied' }, { homeDir: dir, now: t0 });
    assert.equal(evaluateAnomalies({ policy, now: t0 + 1000, homeDir: dir }).state, BREAKER_STATES.ARMED);

    appendAuditEvent({ event: 'SIGN_DENY', decision: 'DENY', result: 'denied' }, { homeDir: dir, now: t0 + 2000 });
    assert.equal(evaluateAnomalies({ policy, now: t0 + 3000, homeDir: dir }).state, BREAKER_STATES.THROTTLED);

    appendAuditEvent({ event: 'SUBMIT_DENY', decision: 'DENY', result: 'denied' }, { homeDir: dir, now: t0 + 4000 });
    const res = evaluateAnomalies({ policy, now: t0 + 5000, homeDir: dir });
    assert.equal(res.state, BREAKER_STATES.TRIPPED);
    assert.equal(res.breaker.triggered_rule, 'repeated_policy_denials');
  }

  // 2. Consecutive simulation reverts
  {
    const { dir } = setupHome();
    const policy = { circuit_breaker: { enabled: true, max_consecutive_reverts: 3, max_sim_failures: 10 } };
    appendAuditEvent({ event: 'SUBMIT_DRY_RUN', decision: 'FAIL', result: 'reverted' }, { homeDir: dir, now: t0 });
    appendAuditEvent({ event: 'SUBMIT_DRY_RUN', decision: 'FAIL', result: 'reverted' }, { homeDir: dir, now: t0 + 1000 });
    appendAuditEvent({ event: 'SUBMIT_DRY_RUN', decision: 'FAIL', result: 'reverted' }, { homeDir: dir, now: t0 + 2000 });
    const res = evaluateAnomalies({ policy, now: t0 + 3000, homeDir: dir });
    assert.equal(res.state, BREAKER_STATES.TRIPPED);
    assert.equal(res.breaker.triggered_rule, 'consecutive_reverts');
  }

  // 3. Velocity spike (ops count in window)
  {
    const { dir } = setupHome();
    const policy = {
      circuit_breaker: {
        enabled: true,
        velocity_window_seconds: 60,
        throttle_ops_in_window: 3,
        max_ops_in_window: 4,
      },
    };
    for (let i = 0; i < 4; i++) {
      appendLedgerRecord(dir, {
        type: 'commit',
        opHash: '0x' + String(i + 1).padStart(64, 'a'),
        ts: t0 + i * 1000,
        native: '100',
        prefund: '10',
        spent: [],
        allow: [],
        byRecipient: { [DEST.toLowerCase()]: { native: '90', erc20: {} } },
      });
    }
    const res = evaluateAnomalies({ policy, now: t0 + 10_000, homeDir: dir });
    assert.equal(res.state, BREAKER_STATES.TRIPPED);
    assert.equal(res.breaker.triggered_rule, 'velocity_spike_ops');
  }

  // 4. New-recipient burst
  {
    const { dir } = setupHome();
    const policy = {
      circuit_breaker: {
        enabled: true,
        new_recipient_window_seconds: 300,
        throttle_new_recipients: 2,
        max_new_recipients: 3,
        max_ops_in_window: 50,
      },
    };
    for (let i = 1; i <= 3; i++) {
      const recip = '0x' + String(i).padStart(40, 'b');
      appendLedgerRecord(dir, {
        type: 'commit',
        opHash: '0x' + String(i).padStart(64, 'c'),
        ts: t0 + i * 1000,
        native: '100',
        prefund: '10',
        spent: [],
        allow: [],
        byRecipient: { [recip]: { native: '90', erc20: {} } },
      });
    }
    const res = evaluateAnomalies({ policy, now: t0 + 5_000, homeDir: dir });
    assert.equal(res.state, BREAKER_STATES.TRIPPED);
    assert.equal(res.breaker.triggered_rule, 'new_recipient_burst');
  }
});

test('fail-closed gating on sign_userop & submit_userop (direct + signerd) and THROTTLED HITL escalation', async () => {
  const { dir, passFile } = setupHome({
    version: 2,
    max_native_wei: '1000000000000000000',
    allow_recipients: [DEST],
    circuit_breaker: {
      enabled: true,
      denial_window_seconds: 300,
      throttle_policy_denials: 2,
      max_policy_denials: 3,
      throttle_cooldown_seconds: 0,
    },
  });
  signPolicyFile({
    policyFile: process.env.BLACKSMITH_POLICY,
    keystoreFile: keystorePath(),
    passwordFile: passFile,
  });

  const rpc = await startMockRpc(1);
  setRpcUrl(rpc.url, []);
  const sockPath = join(dir, 'signerd.sock');
  const daemon = await startSignerd({ socketPath: sockPath, expectedOwner: OWNER_ADDR });

  try {
    keystoreUnlock();
    await signerdCall('keystore.unlock', { role: 'owner' }, { socketPath: sockPath });

    // 2 denied ops -> auto-transitions ARMED -> THROTTLED
    const badOp = makeNativeOp(BAD_DEST, 1000n, 0n);
    await assert.rejects(() => signUserOp(badOp, { chainId: 1, skipSimulation: true }), /allowlist/);
    assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.ARMED);

    await assert.rejects(() => signUserOp(badOp, { chainId: 1, skipSimulation: true }), /allowlist/);
    assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.THROTTLED);

    // While THROTTLED (cooldown=0), a valid op escalates to HITL pending_approval
    const goodOp = makeNativeOp(DEST, 1000n, 1n);
    const pending = await signUserOp(goodOp, { chainId: 1, skipSimulation: true });
    assert.equal(pending.status, 'pending_approval');
    assert.ok(pending.triggers.some((t) => /THROTTLED/.test(t)));

    // Owner approves the escalated op -> signing succeeds
    await approveRequest(pending.approval_id, {
      keystoreFile: keystorePath(),
      passwordFile: passFile,
      expectedOwner: OWNER_ADDR,
      homeDir: dir,
    });
    const signedAfterApprove = await signUserOp(goodOp, { chainId: 1, skipSimulation: true });
    assert.equal(signedAfterApprove.status, 'signed');

    // 3rd denied op -> auto-trips to TRIPPED
    await assert.rejects(() => signUserOp(badOp, { chainId: 1, skipSimulation: true }), /allowlist/);
    assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.TRIPPED);

    // Direct signUserOp & submitUserOp are blocked fail-closed
    const op2 = makeNativeOp(DEST, 1000n, 2n);
    await assert.rejects(() => signUserOp(op2, { chainId: 1, skipSimulation: true }), /circuit breaker TRIPPED/i);
    await assert.rejects(
      () => submitUserOp(signedAfterApprove.op, { chain: 1, dry_run: true, eoa: OWNER_ADDR }),
      /circuit breaker TRIPPED/i,
    );

    // signerd IPC userop.sign & userop.submit are also blocked fail-closed
    await assert.rejects(
      () => signerdCall('userop.sign', { userOp: op2, chain: 1, rpc: rpc.url }, { socketPath: sockPath }),
      /circuit breaker TRIPPED/i,
    );
    await assert.rejects(
      () => signerdCall('userop.submit', { userOp: signedAfterApprove.op, chain: 1, rpc: rpc.url, dry_run: true }, { socketPath: sockPath }),
      /circuit breaker TRIPPED/i,
    );

    // Reset via signerd with owner signature re-arms breaker
    const status = await signerdCall('breaker.status', {}, { socketPath: sockPath });
    assert.equal(status.state, BREAKER_STATES.TRIPPED);
    const sig = castSign(keystorePath(), passFile, status.reset_digest, { personal: true });
    const resetRes = await signerdCall(
      'breaker.reset',
      { approver: OWNER_ADDR, signature: sig, note: 're-arming after audit' },
      { socketPath: sockPath },
    );
    assert.equal(resetRes.state, BREAKER_STATES.ARMED);

    // Signing works again after owner reset
    const signedRes = await signUserOp(op2, { chainId: 1, skipSimulation: true });
    assert.equal(signedRes.status, 'signed');
  } finally {
    await daemon.close();
    await rpc.close();
  }
});

test('bounded default session TTLs enforce defaults, max_session_ttl_seconds, and perpetual opt-in', () => {
  const nowMs = 1_700_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  // Default bounded TTL (7 days) when no policy.json exists
  setupHome();
  const s1 = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], now: nowMs });
  assert.equal(s1.validUntil, nowSec + 7 * 86400);
  assert.notEqual(s1.validUntil, PERPETUAL_VALID_UNTIL);

  // Perpetual rejected by default
  assert.throws(
    () => sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], perpetual: true, now: nowMs }),
    /allow_perpetual_session/i,
  );
  assert.throws(
    () => sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], validUntil: PERPETUAL_VALID_UNTIL, now: nowMs }),
    /allow_perpetual_session/i,
  );

  // Policy-configured default_session_ttl_seconds and max_session_ttl_seconds
  setupHome({
    version: 2,
    max_native_wei: '1000000000000000000',
    allow_recipients: [DEST],
    default_session_ttl_seconds: 3600,
    max_session_ttl_seconds: 7200,
  });
  const s2 = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], now: nowMs });
  assert.equal(s2.validUntil, nowSec + 3600);

  assert.throws(
    () => sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], ttlSeconds: 10800, now: nowMs }),
    /exceeds max_session_ttl_seconds/i,
  );

  // Explicit opt-in with allow_perpetual_session: true
  setupHome({
    version: 2,
    max_native_wei: '1000000000000000000',
    allow_recipients: [DEST],
    allow_perpetual_session: true,
    max_session_ttl_seconds: 7200,
  });
  const base = { targets: [USDC], selectors: ['a9059cbb'], now: nowMs };
  for (const expiry of [{ ttlSeconds: 7201 }, { validUntil: nowSec + 7201 }]) {
    assert.throws(() => sessionCreate({ ...base, ...expiry }), /exceeds max_session_ttl_seconds/i);
  }
  assert.equal(sessionCreate({ ...base, ttlSeconds: 7200 }).validUntil, nowSec + 7200);
  const s3 = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], perpetual: true, now: nowMs });
  assert.equal(s3.validUntil, PERPETUAL_VALID_UNTIL);
});

test('session reconcile detects synced, local-only, merkle drift, expired, and orphaned on-chain keys', async () => {
  const nowMs = 1_700_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const { dir } = setupHome();

  const syncedKey = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], ttlSeconds: 3600, now: nowMs });
  const driftedKey = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], ttlSeconds: 3600, now: nowMs });
  const localOnlyKey = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'], ttlSeconds: 3600, now: nowMs });
  const orphanedAddr = '0x3333333333333333333333333333333333333333';

  const locals = new Map(sessionListLocal().map((k) => [k.address, k]));
  const syncedRoot = sessionMerkle(locals.get(syncedKey.address.toLowerCase())).root;

  const mockCall = async (to, data) => {
    assert.equal(to.toLowerCase(), SESSION_KEY_VALIDATOR.toLowerCase());
    const sel = data.slice(0, 10).toLowerCase();
    if (sel === '0x7ecebe00') {
      return '0x' + encodeUintWord(5n) + encodeUintWord(1n); // lastNonce=5, invalidNonce=1
    }
    if (sel === '0x52721fdd') {
      const sk = ('0x' + data.slice(10 + 24, 10 + 64)).toLowerCase();
      if (sk === syncedKey.address.toLowerCase()) {
        return encodeSessionDataResponse({
          merkleRoot: syncedRoot,
          validAfter: 0,
          validUntil: syncedKey.validUntil,
          nonce: 2n,
        });
      }
      if (sk === driftedKey.address.toLowerCase()) {
        return encodeSessionDataResponse({
          merkleRoot: '0x' + 'ff'.repeat(32),
          validAfter: 0,
          validUntil: driftedKey.validUntil,
          nonce: 3n,
        });
      }
      if (sk === orphanedAddr) {
        return encodeSessionDataResponse({
          merkleRoot: '0x' + '11'.repeat(32),
          validAfter: 0,
          validUntil: nowSec + 86400,
          nonce: 4n,
        });
      }
      return encodeSessionDataResponse({ merkleRoot: '0x' + '00'.repeat(32), validAfter: 0, validUntil: 0, nonce: 0n });
    }
    throw new Error('unexpected selector ' + sel);
  };

  const res = await reconcileSessions({
    account: AA,
    chainId: 1,
    extraKeys: [orphanedAddr],
    callFn: mockCall,
    now: nowMs,
    homeDir: dir,
  });

  assert.equal(res.hasDrift, true);
  assert.equal(res.summary.total, 4);
  assert.equal(res.summary.synced, 1);
  assert.equal(res.summary.drifted, 3);
  assert.equal(res.summary.orphaned_onchain, 1);

  const byAddr = new Map(res.entries.map((e) => [e.session, e]));
  assert.equal(byAddr.get(syncedKey.address.toLowerCase()).status, 'active_synced');
  assert.equal(byAddr.get(driftedKey.address.toLowerCase()).status, 'drift_merkle_mismatch');
  assert.ok(byAddr.get(driftedKey.address.toLowerCase()).disable_calldata.startsWith('0x'));
  assert.equal(byAddr.get(localOnlyKey.address.toLowerCase()).status, 'local_only_not_enabled');
  assert.equal(byAddr.get(orphanedAddr).status, 'orphaned_onchain_active');
  assert.ok(byAddr.get(orphanedAddr).disable_calldata.startsWith('0x'));

  const auditEvents = readAuditLog({ homeDir: dir, event: 'SESSION_RECONCILE' });
  assert.equal(auditEvents.length, 1);
  assert.equal(auditEvents[0].decision, 'DRIFT');
});

test('webhook alert dispatcher redacts secrets/signatures and never blocks on network failure', async () => {
  const rawSig = '0x' + 'ab'.repeat(65);
  const redacted = sanitizeWebhookPayload({
    event: 'BREAKER_TRIPPED',
    private_key: OWNER_PRIV,
    passphrase: 'super-secret-password',
    signature: rawSig,
    nested: { raw_sig: rawSig, safe: 'ok' },
  });
  const s = JSON.stringify(redacted);
  assert.equal(s.includes(OWNER_PRIV.slice(2)), false);
  assert.equal(s.includes('super-secret-password'), false);
  assert.equal(s.includes('ab'.repeat(65)), false);
  assert.equal(redacted.nested.safe, 'ok');

  // Live local HTTP server receives redacted payload
  const received = [];
  const srv = createHttpServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      received.push(JSON.parse(body));
      res.statusCode = 200;
      res.end('ok');
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/hook`;
  try {
    const out = await dispatchWebhookAlert(
      { event: 'BREAKER_TRIPPED', reason: 'test', private_key: OWNER_PRIV, raw_sig: rawSig },
      { urls: [url], timeoutMs: 2000 },
    );
    assert.equal(out.sent, 1);
    assert.equal(received.length, 1);
    assert.equal(JSON.stringify(received[0]).includes(OWNER_PRIV.slice(2)), false);
    assert.equal(JSON.stringify(received[0]).includes('ab'.repeat(65)), false);
  } finally {
    await new Promise((r) => srv.close(r));
  }

  // Failing / unreachable webhook never throws or blocks
  const failed = await dispatchWebhookAlert(
    { event: 'BREAKER_TRIPPED', reason: 'unreachable' },
    {
      urls: ['http://127.0.0.1:1/dead'],
      timeoutMs: 200,
      fetchFn: async () => {
        throw new Error('ECONNREFUSED');
      },
    },
  );
  assert.equal(failed.sent, 0);
  assert.equal(failed.results[0].ok, false);
});

test('panic-cli immediately trips breaker, locks keystores, drops local sessions, drafts disable callData, and logs PANIC', async () => {
  const { dir } = setupHome({
    version: 2,
    max_native_wei: '1000000000000000000',
    allow_recipients: [DEST],
  });

  keystoreUnlock();
  relayerUnlock();
  const s1 = sessionCreate({ targets: [USDC], selectors: ['a9059cbb'] });
  assert.throws(() => sessionCreate({ targets: [USDC], selectors: ['095ea7b3'] }), /allowance/);
  sessionCreate({ targets: [USDC], selectors: ['23b872dd'] });
  sessionUnlock(s1.address);

  assert.ok(unlockedOwner());
  assert.ok(unlockedRelayer());
  assert.ok(unlockedSession());
  assert.equal(sessionStatus().count, 2);

  let out = '';
  const code = await runPanicCli(['panic', '--local', '--reason', 'suspected prompt injection', '--json'], {
    stdout: { write: (chunk) => (out += chunk) },
    stderr: { write: () => {} },
  });
  assert.equal(code, 0);
  const parsed = JSON.parse(out);

  assert.equal(parsed.ok, true);
  assert.equal(parsed.breaker.state, BREAKER_STATES.TRIPPED);
  assert.equal(parsed.breaker.triggered_rule, 'manual_panic');
  assert.equal(parsed.droppedSessions.length, 2);
  assert.equal(parsed.disableDrafts.length, 2);
  assert.ok(parsed.batchDisableCallData.startsWith('0x'));

  // Keystores & sessions locked and wiped
  assert.equal(unlockedOwner(), null);
  assert.equal(unlockedRelayer(), null);
  assert.equal(unlockedSession(), null);
  assert.equal(sessionStatus().count, 0);
  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.TRIPPED);

  // PANIC event recorded in audit.jsonl and chain verifies
  const panicLogs = readAuditLog({ homeDir: dir, event: 'PANIC' });
  assert.equal(panicLogs.length, 1);
  assert.equal(panicLogs[0].decision, 'TRIPPED');
  assert.equal(verifyAuditChain({ homeDir: dir }).ok, true);

  // Subsequent signing is blocked fail-closed
  const rpc = await startMockRpc(1);
  setRpcUrl(rpc.url, []);
  try {
    keystoreUnlock();
    await assert.rejects(
      () => signUserOp(makeNativeOp(DEST, 1000n, 0n), { chainId: 1, skipSimulation: true }),
      /circuit breaker TRIPPED/i,
    );
  } finally {
    await rpc.close();
  }
});
