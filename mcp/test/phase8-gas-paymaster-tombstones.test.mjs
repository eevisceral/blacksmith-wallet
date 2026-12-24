import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  EXECUTE_SEL,
  SESSION_KEY_VALIDATOR,
  encodeExecute,
  hashUserOp,
  requiredPrefund,
} from '../../onchain-ui/kernel.mjs';
import { parsePolicyDocument, resolveNamespacePolicy } from '../policy-schema.mjs';
import { policyEvaluate, reserveSpend } from '../policy.mjs';
import { aggregateRevertedGas, readLedgerRecords, recordRevertedGas } from '../spend-ledger.mjs';
import { parsePaymasterAndData, validatePaymasterPolicy, verifyPaymasterOnChain } from '../paymaster.mjs';
import {
  assertKeyNotRevoked,
  bumpRevocationEpoch,
  getRevocationEpoch,
  isKeyTombstoned,
  recordTombstone,
  tombstonesPath,
  verifyTombstoneChain,
} from '../tombstone.mjs';
import {
  encodeInvalidateNonceExecute,
  reconcileSessions,
  sessionCreate,
  sessionImport,
  sessionLock,
  sessionRevokeLocal,
  sessionUnlock,
  sessionsPath,
} from '../session.mjs';
import {
  emptyOpFields,
  heldSigned,
  liveSubmitGuards,
  purgeAllSignedSessions,
  rememberSigned,
} from '../aa-sign.mjs';
import { BREAKER_STATES, evaluateAnomalies, getBreakerState } from '../monitor.mjs';
import { readAuditLog } from '../audit.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { callTool } from '../tools.mjs';
import { createPrng, deriveSeed, resolvePbtConfig } from './pbt.mjs';

const SENDER = '0x1111111111111111111111111111111111111111';
const RECIP = '0x2222222222222222222222222222222222222222';
const TOKEN = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const PAYMASTER_A = '0x3333333333333333333333333333333333333333';
const PAYMASTER_B = '0x4444444444444444444444444444444444444444';
const ROGUE_PM = '0x5555555555555555555555555555555555555555';

function withTempHome(t, extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p8-'));
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  const prevSock = process.env.BLACKSMITH_SIGNERD_SOCK;
  const passFile = join(dir, 'pass.txt');
  writeFileSync(passFile, 'test-passphrase-phase8\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  delete process.env.BLACKSMITH_SIGNERD_SOCK;
  const prevExtra = {};
  for (const [k, v] of Object.entries(extraEnv)) {
    prevExtra[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  t.after(() => {
    sessionLock('*');
    purgeAllSignedSessions();
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevPass === undefined) delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
    else process.env.BLACKSMITH_KEYSTORE_PASS_FILE = prevPass;
    if (prevSock === undefined) delete process.env.BLACKSMITH_SIGNERD_SOCK;
    else process.env.BLACKSMITH_SIGNERD_SOCK = prevSock;
    for (const [k, v] of Object.entries(prevExtra)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, passFile };
}

function makeOp(overrides = {}) {
  return {
    sender: SENDER,
    nonce: 0n,
    initCode: '0x',
    callData: encodeExecute(RECIP, 1000n, '0x'),
    callGasLimit: 100_000n,
    verificationGasLimit: 150_000n,
    preVerificationGas: 50_000n,
    maxFeePerGas: 10_000_000_000n, // 10 gwei -> prefund = 300_000 * 10 gwei = 3e15 wei (0.003 ETH)
    maxPriorityFeePerGas: 1_000_000_000n, // 1 gwei
    paymasterAndData: '0x',
    signature: '0x',
    ...overrides,
  };
}

function makeBasePolicy(overrides = {}) {
  return parsePolicyDocument({
    version: 2,
    max_native_wei: '10000000000000000000', // 10 ETH
    max_erc20: { [TOKEN]: '1000000000' },
    allow_recipients: [RECIP, TOKEN],
    ...overrides,
  });
}

// ---------------------------------------------------------------------------
// 1. Cumulative Gas & Relayer Spend Caps
// ---------------------------------------------------------------------------

test('Phase 8: per-op gas caps (max_gas_wei_per_op, max_priority_fee_gwei, max_base_fee_gwei, relayer floor)', () => {
  const pol = makeBasePolicy({
    gas_limits: {
      max_gas_wei_per_op: '4000000000000000', // 0.004 ETH
      max_priority_fee_gwei: '1.5',
      max_base_fee_gwei: '15',
      max_relayer_wei_per_op: '1500000000000000', // 0.0015 ETH
      min_relayer_balance_wei: '50000000000000000', // 0.05 ETH
    },
  });

  // Base op: prefund = 3e15 wei, maxFee = 10 gwei, maxPrio = 1 gwei (implied base = 9 gwei <= 15 gwei)
  const okOp = makeOp();
  assert.equal(policyEvaluate(okOp, pol, { relayerGasWei: 500_000_000_000_000n, relayerBalanceWei: 100_000_000_000_000_000n, baseFeePerGas: 9_000_000_000n }).action, 'ALLOW');

  // Exceeds max_priority_fee_gwei (1.5 gwei = 1_500_000_000 wei)
  const highPrio = makeOp({ maxPriorityFeePerGas: 1_500_000_001n });
  const rPrio = policyEvaluate(highPrio, pol);
  assert.equal(rPrio.action, 'DENY');
  assert.match(rPrio.reason, /max_priority_fee_gwei/);

  // Exceeds max_base_fee_gwei via live block baseFeePerGas
  const rBlockBase = policyEvaluate(okOp, pol, { baseFeePerGas: 16_000_000_000n });
  assert.equal(rBlockBase.action, 'DENY');
  assert.match(rBlockBase.reason, /max_base_fee_gwei/);

  // Exceeds max_base_fee_gwei via implied base fee (maxFee - maxPrio = 20 - 1 = 19 gwei > 15 gwei)
  const highImpliedBase = makeOp({ maxFeePerGas: 20_000_000_000n, callGasLimit: 50_000n, verificationGasLimit: 50_000n, preVerificationGas: 10_000n });
  const rImplied = policyEvaluate(highImpliedBase, pol);
  assert.equal(rImplied.action, 'DENY');
  assert.match(rImplied.reason, /max_base_fee_gwei/);

  // Exceeds max_gas_wei_per_op when outer relayerGasWei pushes total above 0.004 ETH (3e15 + 1.2e15 = 4.2e15)
  const rTotalGas = policyEvaluate(okOp, pol, { relayerGasWei: 1_200_000_000_000_000n });
  assert.equal(rTotalGas.action, 'DENY');
  assert.match(rTotalGas.reason, /max_gas_wei_per_op/);

  // Exceeds max_relayer_wei_per_op
  const smallPrefundOp = makeOp({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 500_000_000n });
  const rRelayerOp = policyEvaluate(smallPrefundOp, pol, { relayerGasWei: 2_000_000_000_000_000n });
  assert.equal(rRelayerOp.action, 'DENY');
  assert.match(rRelayerOp.reason, /max_relayer_wei_per_op/);

  // Below min_relayer_balance_wei floor
  const rFloor = policyEvaluate(okOp, pol, { relayerBalanceWei: 49_000_000_000_000_000n });
  assert.equal(rFloor.action, 'DENY');
  assert.match(rFloor.reason, /min_relayer_balance_wei/);
});

test('Phase 8: rolling-window cumulative gas & relayer caps halt gas-griefing loops and replenish after window', (t) => {
  withTempHome(t);
  const pol = makeBasePolicy({
    gas_limits: {
      max_gas_wei_per_op: '5000000000000000', // 0.005 ETH
      max_gas_wei_window: {
        '1h': '8000000000000000', // 0.008 ETH / hour
      },
      max_relayer_wei_window: {
        '1h': '2500000000000000', // 0.0025 ETH / hour
      },
    },
  });

  const t0 = 1_750_000_000_000;
  // Each op: prefund = 3e15, relayerGasWei = 1e15 => total gas = 4e15
  const op1 = makeOp({ nonce: 1n });
  const op2 = makeOp({ nonce: 2n });
  const op3 = makeOp({ nonce: 3n });
  const h1 = hashUserOp(op1, 1);
  const h2 = hashUserOp(op2, 1);
  const h3 = hashUserOp(op3, 1);

  assert.equal(reserveSpend(op1, h1, pol, true, { chainId: 1, now: t0, relayerGasWei: 1_000_000_000_000_000n }), '');
  assert.equal(reserveSpend(op2, h2, pol, true, { chainId: 1, now: t0 + 10_000, relayerGasWei: 1_000_000_000_000_000n }), '');

  // 3rd op would push 1h cumulative gas to 12e15 > 8e15 -> DENIED
  const err3 = reserveSpend(op3, h3, pol, true, { chainId: 1, now: t0 + 20_000, relayerGasWei: 1_000_000_000_000_000n });
  assert.match(err3, /max_gas_wei_window/);

  // After 1h + 15s (past both op1 and op2), rolling window expires and op3 is allowed again
  assert.equal(
    reserveSpend(op3, h3, pol, true, { chainId: 1, now: t0 + 3615 * 1000, relayerGasWei: 1_000_000_000_000_000n }),
    '',
  );

  // Relayer window check: 2 more ops with small prefund (3e14) but 1e15 relayer gas each -> 3e15 > 2.5e15
  const small1 = makeOp({ nonce: 4n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n });
  const small2 = makeOp({ nonce: 5n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n });
  assert.equal(
    reserveSpend(small1, hashUserOp(small1, 1), pol, true, { chainId: 1, now: t0 + 3616 * 1000, relayerGasWei: 1_000_000_000_000_000n }),
    '',
  );
  const errRel = reserveSpend(small2, hashUserOp(small2, 1), pol, true, {
    chainId: 1,
    now: t0 + 3617 * 1000,
    relayerGasWei: 1_000_000_000_000_000n,
  });
  assert.match(errRel, /max_relayer_wei_window/);
});

test('Phase 8: reverted-gas burn counts against rolling gas caps and trips circuit breaker', (t) => {
  const { dir } = withTempHome(t);
  const pol = makeBasePolicy({
    gas_limits: {
      max_gas_wei_window: { '1h': '10000000000000000' },
      max_reverted_gas_wei_per_hour: '5000000000000000', // 0.005 ETH
    },
  });
  const now = 1_750_000_000_000;

  recordRevertedGas(dir, {
    opHash: '0x' + 'aa'.repeat(32),
    gasWei: 3_000_000_000_000_000n,
    chainId: 1,
    reason: 'AA23 reverted',
    now,
  });
  recordRevertedGas(dir, {
    opHash: '0x' + 'bb'.repeat(32),
    gasWei: 2_500_000_000_000_000n,
    chainId: 1,
    reason: 'execution reverted',
    now: now + 5000,
  });

  const rev = aggregateRevertedGas(readLedgerRecords(dir), { now: now + 6000 });
  assert.equal(rev.gasWei, 5_500_000_000_000_000n);
  assert.equal(rev.count, 2);

  // Policy blocks next reserveSpend due to max_reverted_gas_wei_per_hour
  const op = makeOp({ nonce: 10n });
  const err = reserveSpend(op, hashUserOp(op, 1), pol, false, { chainId: 1, now: now + 6000 });
  assert.match(err, /max_reverted_gas_wei_per_hour/);

  // Monitor trips circuit breaker automatically
  const mon = evaluateAnomalies({ policy: pol, now: now + 6000, homeDir: dir });
  assert.equal(mon.state, BREAKER_STATES.TRIPPED);
  assert.equal(mon.breaker.triggered_rule, 'reverted_gas_burn_exceeded');
});

// ---------------------------------------------------------------------------
// 2. Policy-Bounded Optional ERC-4337 Paymaster Support
// ---------------------------------------------------------------------------

test('Phase 8: paymasterAndData is off by default and strictly rejected unless enabled + allowlisted', () => {
  const pmData = PAYMASTER_A + 'deadbeef';
  const op = makeOp({ paymasterAndData: pmData });

  // Without policy / disabled policy -> rejected everywhere
  assert.match(emptyOpFields(op), /paymasterAndData must be empty/);
  assert.match(
    liveSubmitGuards({ exclusiveRpc: true, chain: 1, rpcChainId: 1, initCode: '0x', paymasterAndData: pmData }),
    /paymasterAndData must be empty/,
  );

  const disabledPol = makeBasePolicy({
    paymaster_policy: { enabled: false, allow_paymasters: [PAYMASTER_A] },
  });
  assert.equal(policyEvaluate(op, disabledPol).action, 'DENY');
  assert.match(policyEvaluate(op, disabledPol).reason, /paymasterAndData is disabled by default/);
  assert.match(emptyOpFields(op, { policy: disabledPol }), /paymasterAndData must be empty/);

  // Malformed paymasterAndData (< 20 bytes, zero address, odd hex)
  assert.ok(parsePaymasterAndData('0x1234').error);
  assert.ok(parsePaymasterAndData('0x' + '00'.repeat(20)).error);
  assert.ok(parsePaymasterAndData('0x123').error);
});

test('Phase 8: allowlisted paymaster enforces validity window, payload size, per-op and rolling sponsorship caps', (t) => {
  withTempHome(t);
  const nowSec = 1_750_000_000;
  const nowMs = nowSec * 1000;

  const pol = makeBasePolicy({
    max_native_wei: '10000', // Tiny Kernel native cap (only covers 1000 wei call value, NOT 3e15 prefund!)
    paymaster_policy: {
      enabled: true,
      valid_after: nowSec - 60,
      valid_until: nowSec + 3600,
      max_paymaster_data_bytes: 32,
      max_sponsor_wei_per_op: '4000000000000000', // 0.004 ETH
      max_sponsor_wei_window: { '1h': '7000000000000000' }, // 0.007 ETH
      allow_paymasters: [
        {
          address: PAYMASTER_A,
          valid_until: nowSec + 1800,
          max_sponsor_wei_per_op: '3500000000000000', // 0.0035 ETH
          max_sponsor_wei_window: { '1h': '6500000000000000' }, // 0.0065 ETH
        },
      ],
    },
  });

  // Unallowlisted paymaster rejected
  const rogueOp = makeOp({ paymasterAndData: ROGUE_PM + 'aa'.repeat(4) });
  assert.match(policyEvaluate(rogueOp, pol, { now: nowMs }).reason, /not in paymaster_policy.allow_paymasters/);

  // Payload too large (> 32 bytes) rejected
  const bigDataOp = makeOp({ paymasterAndData: PAYMASTER_A + 'aa'.repeat(33) });
  assert.match(policyEvaluate(bigDataOp, pol, { now: nowMs }).reason, /max_paymaster_data_bytes/);

  // Outside validity window (before valid_after or after per-entry valid_until)
  const validOp = makeOp({ maxFeePerGas: 5_000_000_000n, paymasterAndData: PAYMASTER_A + '11223344' });
  assert.match(policyEvaluate(validOp, pol, { now: (nowSec - 120) * 1000 }).reason, /not valid until/);
  assert.match(policyEvaluate(validOp, pol, { now: (nowSec + 1801) * 1000 }).reason, /expired/);

  // Exceeds per-paymaster max_sponsor_wei_per_op (prefund = 600k * 6 gwei = 3.6e15 > 3.5e15)
  const expensiveOp = makeOp({ paymasterAndData: PAYMASTER_A + '11223344', maxFeePerGas: 6_000_000_000n });
  assert.match(policyEvaluate(expensiveOp, pol, { now: nowMs }).reason, /max_sponsor_wei_per_op/);

  // Valid sponsored op passes even though Kernel max_native_wei is only 10_000 wei (prefund is sponsored!)
  assert.equal(policyEvaluate(validOp, pol, { now: nowMs }).action, 'ALLOW');
  assert.equal(emptyOpFields(validOp, { policy: pol, now: nowMs }), '');
  assert.equal(
    liveSubmitGuards({
      exclusiveRpc: true,
      chain: 1,
      rpcChainId: 1,
      initCode: '0x',
      paymasterAndData: validOp.paymasterAndData,
      policy: pol,
      now: nowMs,
    }),
    '',
  );

  // Rolling sponsorship window: 2 ops * 3e15 = 6e15 <= 6.5e15 pass; 3rd op (9e15 > 6.5e15) rejected
  const op1 = makeOp({ maxFeePerGas: 5_000_000_000n, nonce: 1n, paymasterAndData: PAYMASTER_A + '01' });
  const op2 = makeOp({ maxFeePerGas: 5_000_000_000n, nonce: 2n, paymasterAndData: PAYMASTER_A + '02' });
  const op3 = makeOp({ maxFeePerGas: 5_000_000_000n, nonce: 3n, paymasterAndData: PAYMASTER_A + '03' });
  assert.equal(reserveSpend(op1, hashUserOp(op1, 1), pol, true, { chainId: 1, now: nowMs }), '');
  assert.equal(reserveSpend(op2, hashUserOp(op2, 1), pol, true, { chainId: 1, now: nowMs + 1000 }), '');
  const err3 = reserveSpend(op3, hashUserOp(op3, 1), pol, true, { chainId: 1, now: nowMs + 2000 });
  assert.match(err3, /sponsorship.*exceeds cap/);
});

test('Phase 8: verifyPaymasterOnChain checks deployed code and EntryPoint deposit floor', async () => {
  const pol = makeBasePolicy({
    paymaster_policy: {
      enabled: true,
      allow_paymasters: [PAYMASTER_A],
      require_paymaster_code: true,
      min_paymaster_deposit_wei: '10000000000000000', // 0.01 ETH
    },
  });

  // No code -> rejected
  const noCode = await verifyPaymasterOnChain(PAYMASTER_A, pol, {
    jrpcFn: async (m) => (m === 'eth_getCode' ? '0x' : '0x0'),
  });
  assert.equal(noCode.ok, false);
  assert.match(noCode.error, /no deployed contract code/);

  // Code present but deposit too low -> rejected
  const lowDep = await verifyPaymasterOnChain(PAYMASTER_A, pol, {
    jrpcFn: async (m) => {
      if (m === 'eth_getCode') return '0x60806040';
      return '0x' + (5_000_000_000_000_000n).toString(16).padStart(64, '0');
    },
  });
  assert.equal(lowDep.ok, false);
  assert.match(lowDep.error, /min_paymaster_deposit_wei/);

  // Code present + sufficient deposit -> accepted
  const ok = await verifyPaymasterOnChain(PAYMASTER_A, pol, {
    jrpcFn: async (m) => {
      if (m === 'eth_getCode') return '0x60806040';
      return '0x' + (20_000_000_000_000_000n).toString(16).padStart(64, '0');
    },
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.depositWei, 20_000_000_000_000_000n);
});

test('Phase 8: explain_userop decodes and displays paymaster address when paymasterAndData is set', async () => {
  const op = makeOp({ paymasterAndData: PAYMASTER_A + 'cafebabe' });
  const text = await callTool('explain_userop', { userOp: op });
  assert.match(text, new RegExp(`paymaster ${PAYMASTER_A}`, 'i'));
});

test('Phase 8: namespace resolution strictly tightens gas_limits and paymaster_policy (never widens)', () => {
  const parent = makeBasePolicy({
    gas_limits: {
      max_gas_wei_per_op: '5000000000000000',
      max_gas_wei_window: { '1h': '20000000000000000' },
      max_priority_fee_gwei: '2',
      max_base_fee_gwei: '30',
      min_relayer_balance_wei: '100000000000000000',
    },
    paymaster_policy: {
      enabled: true,
      allow_paymasters: [PAYMASTER_A],
      max_sponsor_wei_per_op: '5000000000000000',
    },
    namespaces: {
      trader: {
        gas_limits: {
          max_gas_wei_per_op: '99999999999999999', // tries to widen
          max_gas_wei_window: { '1h': '10000000000000000' }, // tighter
          max_priority_fee_gwei: '5', // tries to widen
          max_base_fee_gwei: '10', // tighter
          min_relayer_balance_wei: '10000000000000000', // tries to lower floor
        },
        paymaster_policy: {
          enabled: true,
          allow_paymasters: [PAYMASTER_A, ROGUE_PM], // tries to add ROGUE_PM
          max_sponsor_wei_per_op: '99999999999999999', // tries to widen
        },
      },
    },
  });

  const eff = resolveNamespacePolicy(parent, 'trader');
  assert.equal(eff.gas_limits.max_gas_wei_per_op, 5_000_000_000_000_000n);
  assert.equal(eff.gas_limits.max_gas_wei_window['1h'].limit, 10_000_000_000_000_000n);
  assert.equal(eff.gas_limits.max_priority_fee_gwei_wei, 2_000_000_000n);
  assert.equal(eff.gas_limits.max_base_fee_gwei_wei, 10_000_000_000n);
  assert.equal(eff.gas_limits.min_relayer_balance_wei, 100_000_000_000_000_000n);
  assert.deepEqual(
    eff.paymaster_policy.allow_paymasters.map((p) => p.address),
    [PAYMASTER_A],
  );
  assert.equal(eff.paymaster_policy.max_sponsor_wei_per_op, 5_000_000_000_000_000n);
});

// ---------------------------------------------------------------------------
// 3. Revoked-Key Tombstones & Epoch-Based Invalidation
// ---------------------------------------------------------------------------

test('Phase 8: revoked-key tombstone blocks backup-restore replay, logs TOMBSTONE_VIOLATION, and trips breaker', (t) => {
  const { dir } = withTempHome(t);
  const created = sessionCreate({
    targets: [TOKEN],
    selectors: ['0xa9059cbb'],
  });
  const backupPath = join(dir, 'sessions.backup.json');
  copyFileSync(sessionsPath(), backupPath);
  const backupRec = JSON.parse(readFileSync(backupPath, 'utf8')).keys[0];

  // Revoke locally -> permanently tombstoned in tombstones.jsonl
  sessionRevokeLocal(created.address, undefined, { reason: 'compromised_agent', actor: 'owner' });
  assert.ok(isKeyTombstoned(created.address, { homeDir: dir }));
  assert.equal(verifyTombstoneChain({ homeDir: dir }).ok, true);

  // Adversarial backup restore: copy old sessions.json back onto disk
  copyFileSync(backupPath, sessionsPath());

  // Attempt to unlock restored key -> MUST fail + trip circuit breaker
  assert.throws(() => sessionUnlock(created.address), /tombstone:.*permanently revoked/i);
  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.TRIPPED);
  assert.equal(getBreakerState({ homeDir: dir }).triggered_rule, 'tombstone_replay_attempt');

  // Attempt to re-import via sessionImport -> MUST also fail
  assert.throws(() => sessionImport(backupRec), /tombstone:.*permanently revoked/i);

  const audits = readAuditLog({ homeDir: dir, event: 'TOMBSTONE_VIOLATION' });
  assert.ok(audits.length >= 2);
});

test('Phase 8: epoch-based O(1) bulk invalidation rejects all pre-epoch keys even after backup restore', (t) => {
  const { dir } = withTempHome(t);
  const s1 = sessionCreate({ targets: [TOKEN], selectors: ['0xa9059cbb'] });
  assert.equal(s1.epoch, 0);
  const backupPath = join(dir, 'sessions.epoch0.json');
  copyFileSync(sessionsPath(), backupPath);

  // Bump revocation epoch to 1
  const bumped = bumpRevocationEpoch({ reason: 'incident_rotation', actor: 'owner', homeDir: dir });
  assert.equal(bumped.epoch, 1);
  assert.equal(getRevocationEpoch({ homeDir: dir }), 1);

  // Epoch-0 key can no longer be unlocked (even if backup is on disk)
  copyFileSync(backupPath, sessionsPath());
  assert.throws(() => sessionUnlock(s1.address), /invalidated epoch 0.*current revocation epoch is 1/i);

  // Fresh key created after bump gets epoch 1 and passes assertKeyNotRevoked
  const s2 = sessionCreate({ targets: [TOKEN], selectors: ['0xa9059cbb'] });
  assert.equal(s2.epoch, 1);
  assert.equal(assertKeyNotRevoked(s2.address, { sessionEpoch: s2.epoch, homeDir: dir }).ok, true);
});

test('Phase 8: tampered tombstones.jsonl fails closed', (t) => {
  const { dir } = withTempHome(t);
  recordTombstone({ address: PAYMASTER_A, reason: 'test', homeDir: dir });
  assert.equal(verifyTombstoneChain({ homeDir: dir }).ok, true);

  // Flip a character in tombstones.jsonl
  const p = tombstonesPath(dir);
  const raw = readFileSync(p, 'utf8');
  writeFileSync(p, raw.replace('"test"', '"tamp"'), { mode: 0o600 });

  assert.equal(verifyTombstoneChain({ homeDir: dir }).ok, false);
  assert.throws(() => assertKeyNotRevoked(PAYMASTER_B, { homeDir: dir }), /tombstone registry integrity failure/i);
});

test('Phase 8: reconcileSessions flags tombstoned keys still active on-chain and encodeInvalidateNonceExecute encodes correctly', async (t) => {
  const { dir } = withTempHome(t);
  const sk = '0x7777777777777777777777777777777777777777';
  recordTombstone({ address: sk, reason: 'rotated', homeDir: dir });

  const futureVu = Math.floor(Date.now() / 1000) + 86400;
  const mockCall = async (_to, data) => {
    if (data.startsWith('0x7ecebe00')) {
      // nonces(account) -> lastNonce=5, invalidNonce=1
      return '0x' + (5n).toString(16).padStart(64, '0') + (1n).toString(16).padStart(64, '0');
    }
    // sessionData(sk, account) -> active with nonce=4 > invalidNonce=1
    return (
      '0x' +
      '00'.repeat(32) +
      (0n).toString(16).padStart(64, '0') +
      BigInt(futureVu).toString(16).padStart(64, '0') +
      '00'.repeat(32) +
      (4n).toString(16).padStart(64, '0')
    );
  };

  const rec = await reconcileSessions({
    account: SENDER,
    chainId: 1,
    extraKeys: [sk],
    callFn: mockCall,
    homeDir: dir,
  });
  assert.equal(rec.hasDrift, true);
  assert.equal(rec.entries[0].status, 'tombstoned_onchain_active');
  assert.ok(rec.entries[0].disable_calldata);

  const invCd = encodeInvalidateNonceExecute(5n);
  assert.ok(invCd.startsWith('0x' + EXECUTE_SEL));
  assert.ok(invCd.toLowerCase().includes(SESSION_KEY_VALIDATOR.slice(2).toLowerCase()));
});

test('Phase 8: signerd IPC session.revoke, session.tombstones, session.bump_epoch, and panic tombstone + purge held ops', async (t) => {
  const { dir } = withTempHome(t);
  const sock = join(dir, 'signerd.sock');
  const daemon = await startSignerd({ socketPath: sock, requireSignedPolicy: false });
  t.after(async () => {
    await daemon.close();
  });
  process.env.BLACKSMITH_SIGNERD_SOCK = sock;

  const s1 = await signerdCall('session.create', { targets: [TOKEN], selectors: ['0xa9059cbb'] });
  const s2 = await signerdCall('session.create', { targets: [TOKEN], selectors: ['0xa9059cbb'] });

  // Simulate held pre-signed op for s1
  const fakeOp = makeOp({ nonce: 42n });
  const fakeHash = hashUserOp(fakeOp, 1);
  rememberSigned(fakeOp, fakeHash, { signer: 'session', session: s1.address, sessionEpoch: 0 });
  assert.ok(heldSigned(fakeHash));

  const rev = await signerdCall('session.revoke', { session: s1.address, reason: 'agent_compromised' });
  assert.equal(rev.tombstoned, true);
  assert.equal(rev.purgedSignedOps, 1);
  assert.equal(heldSigned(fakeHash), null);

  const tombs = await signerdCall('session.tombstones');
  assert.equal(tombs.ok, true);
  assert.equal(tombs.keys.length, 1);
  assert.equal(tombs.keys[0].address, s1.address.toLowerCase());

  const bump = await signerdCall('session.bump_epoch', { reason: 'scheduled_rotation', invalidateNonce: '7' });
  assert.equal(bump.epoch, 1);
  assert.ok(bump.invalidateNonceCallData);

  // Panic drops & tombstones s2 and bumps epoch to 2
  const pan = await signerdCall('panic', { reason: 'test_panic' });
  assert.equal(pan.breaker.state, BREAKER_STATES.TRIPPED);
  assert.equal(pan.revocationEpoch, 2);
  assert.ok(isKeyTombstoned(s2.address, { homeDir: dir }));
});

// ---------------------------------------------------------------------------
// 4. Property-Based Tests (PBT)
// ---------------------------------------------------------------------------

test('Phase 8 PBT: rolling gas-window conservation invariant (never exceeds cap under interleaved ops + reverts)', (t) => {
  const { seed, runs } = resolvePbtConfig({ runs: 60 });
  const rng = createPrng(deriveSeed(seed, 'phase8-gas-conservation'));

  for (let r = 0; r < runs; r++) {
    const dir = mkdtempSync(join(tmpdir(), 'bs-p8-pbt-gas-'));
    const prevHome = process.env.BLACKSMITH_HOME;
    process.env.BLACKSMITH_HOME = dir;
    try {
      const cap = rng.bigint(2_000_000_000_000_000n, 20_000_000_000_000_000n);
      const pol = makeBasePolicy({
        gas_limits: {
          max_gas_wei_window: { '1h': cap.toString() },
        },
      });
      let now = 1_750_000_000_000;
      const accepted = []; // { ts, gasWei }

      const steps = rng.int(4, 10);
      for (let s = 0; s < steps; s++) {
        now += rng.int(1, 900) * 1000;
        const gasLimit = rng.bigint(20_000n, 100_000n);
        const maxFee = rng.bigint(1_000_000_000n, 20_000_000_000n);
        const op = makeOp({
          nonce: BigInt(s + 1),
          callGasLimit: gasLimit,
          verificationGasLimit: gasLimit,
          preVerificationGas: 10_000n,
          maxFeePerGas: maxFee,
          maxPriorityFeePerGas: 100_000_000n,
        });
        const relayerGas = rng.bigint(0n, 1_000_000_000_000_000n);
        const prefund = requiredPrefund(op.callGasLimit, op.verificationGasLimit, op.preVerificationGas, op.maxFeePerGas);
        const opGasTotal = prefund + relayerGas;

        if (rng.bool(0.2)) {
          recordRevertedGas(dir, { opHash: hashUserOp(op, 1), gasWei: prefund, chainId: 1, now });
          accepted.push({ ts: now, gasWei: prefund });
          continue;
        }

        const err = reserveSpend(op, hashUserOp(op, 1), pol, true, { chainId: 1, now, relayerGasWei: relayerGas });
        const windowSum = accepted
          .filter((x) => x.ts >= now - 3600 * 1000)
          .reduce((acc, x) => acc + x.gasWei, 0n);

        if (!err) {
          accepted.push({ ts: now, gasWei: opGasTotal });
          assert.ok(
            windowSum + opGasTotal <= cap,
            `Gas conservation violated on run ${r} step ${s}: ${windowSum + opGasTotal} > ${cap}`,
          );
        } else {
          assert.ok(
            windowSum + opGasTotal > cap || opGasTotal > cap,
            `Unexpected gas denial on run ${r} step ${s}: ${err}`,
          );
        }
      }
    } finally {
      if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
      else process.env.BLACKSMITH_HOME = prevHome;
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('Phase 8 PBT: paymaster policy never accepts unallowlisted, expired, or over-cap sponsorships', () => {
  const { seed, runs } = resolvePbtConfig({ runs: 150 });
  const rng = createPrng(deriveSeed(seed, 'phase8-paymaster-invariants'));

  for (let r = 0; r < runs; r++) {
    const enabled = rng.bool(0.75);
    const baseSec = 1_750_000_000;
    const validAfter = baseSec - rng.int(100, 1000);
    const validUntil = baseSec + rng.int(100, 1000);
    const maxPerOp = rng.bigint(1_000_000_000_000_000n, 10_000_000_000_000_000n);
    const maxBytes = rng.int(4, 64);

    const pol = makeBasePolicy({
      paymaster_policy: {
        enabled,
        valid_after: validAfter,
        valid_until: validUntil,
        max_paymaster_data_bytes: maxBytes,
        max_sponsor_wei_per_op: maxPerOp.toString(),
        allow_paymasters: [PAYMASTER_A, PAYMASTER_B],
      },
    });

    const chosenPm = rng.bool(0.6) ? (rng.bool(0.5) ? PAYMASTER_A : PAYMASTER_B) : ROGUE_PM;
    const dataLen = rng.int(0, maxBytes + 16);
    const pmAndData = chosenPm + 'ab'.repeat(dataLen);
    const nowSec = baseSec + rng.int(-1500, 1500);
    const prefund = rng.bigint(500_000_000_000_000n, 15_000_000_000_000_000n);
    const op = makeOp({ paymasterAndData: pmAndData });

    const res = validatePaymasterPolicy(op, pol, { now: nowSec * 1000, prefund });
    const shouldAllow =
      enabled &&
      (chosenPm === PAYMASTER_A || chosenPm === PAYMASTER_B) &&
      nowSec >= validAfter &&
      nowSec <= validUntil &&
      dataLen <= maxBytes &&
      prefund <= maxPerOp;

    assert.equal(res.ok, shouldAllow, `Paymaster invariant mismatch on run ${r}: got ${res.ok}, expected ${shouldAllow} (${res.error})`);
  }
});

test('Phase 8 PBT: tombstone and epoch monotonicity never permit any revoked or pre-epoch key', () => {
  const { seed, runs } = resolvePbtConfig({ runs: 50 });
  const rng = createPrng(deriveSeed(seed, 'phase8-tombstone-invariants'));

  for (let r = 0; r < runs; r++) {
    const dir = mkdtempSync(join(tmpdir(), 'bs-p8-pbt-tomb-'));
    try {
      const revoked = new Set();
      const issued = []; // { addr, epoch }
      let curEpoch = 0;

      const ops = rng.int(5, 14);
      for (let i = 0; i < ops; i++) {
        const action = rng.int(0, 2);
        if (action === 0) {
          const addr = '0x' + (0x1000000000000000000000000000000000000000n + BigInt(r * 100 + i)).toString(16).padStart(40, '0');
          issued.push({ addr, epoch: curEpoch });
        } else if (action === 1 && issued.length > 0) {
          const pick = issued[rng.int(0, issued.length - 1)];
          recordTombstone({ address: pick.addr, reason: 'pbt_revoke', homeDir: dir });
          revoked.add(pick.addr);
        } else {
          curEpoch += 1;
          bumpRevocationEpoch({ reason: 'pbt_bump', homeDir: dir });
        }

        assert.equal(verifyTombstoneChain({ homeDir: dir }).ok, true);
        assert.equal(getRevocationEpoch({ homeDir: dir }), curEpoch);

        for (const k of issued) {
          const mustReject = revoked.has(k.addr) || k.epoch < curEpoch;
          if (mustReject) {
            assert.throws(() => assertKeyNotRevoked(k.addr, { sessionEpoch: k.epoch, homeDir: dir }));
          } else {
            assert.equal(assertKeyNotRevoked(k.addr, { sessionEpoch: k.epoch, homeDir: dir }).ok, true);
          }
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('legacy balances carry forward once and a new approval can clear an allowance', async () => {
  const { buildLifetimeBook } = await import('../spend-ledger.mjs');
  const legacy = { native: 50n, spent: { t: 50n }, allow: { t: { s: 30n } }, ops: { old: true } };
  const entries = [
    { opHash: 'old', native: '20', spent: [['t', '20']] },
    { opHash: 'new', native: '10', spent: [['t', '10']], allow: [['t', 's', '0', 'set']] },
  ];
  const first = buildLifetimeBook(entries, legacy);
  const second = buildLifetimeBook(entries, first);
  for (const book of [first, second]) {
    assert.equal(book.native, 60n);
    assert.equal(book.spent.t, 60n);
    assert.equal(book.allow.t.s, 0n);
  }
});
