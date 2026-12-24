import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  PLACEHOLDER_ECDSA,
  ZERO_ADDR,
  encodeExecute,
  encodeTransfer,
  hashUserOp,
} from '../../onchain-ui/kernel.mjs';
import { encryptKeystore, privateToAddress } from '../eth-crypto.mjs';
import {
  exportOtlpJson,
  getMetricsSnapshot,
  readTelemetry,
  recordBreakerEvent,
  recordGasSpent,
  recordPolicyDecision,
  recordSimulationOutcome,
  redactAttributes,
  redactTelemetryValue,
  resetInMemoryMetrics,
  startSpan,
  telemetryPath,
} from '../telemetry.mjs';
import {
  checkGlobalBudget,
  computeMoveValuation,
  getGlobalBudgetStatus,
  parseUsdToCents,
} from '../global-budget.mjs';
import { parsePolicyDocument } from '../policy-schema.mjs';
import { reserveSpend, signPolicyFile } from '../policy.mjs';
import { isKeyTombstoned } from '../tombstone.mjs';
import { executeFreezeAll, buildChainFreezePayloads, FREEZE_CHAINS } from '../freeze-all.mjs';
import { runCli as runPanicCli } from '../panic-cli.mjs';
import { getBreakerState } from '../monitor.mjs';
import { callTool } from '../tools.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import {
  grantPermissionsToPolicy,
  handleWalletGrantPermissions,
  handleWalletRevokePermissions,
  policyToGrantPermissions,
} from '../bridges/erc7715.mjs';
import {
  authorizationHash,
  encodeAuthorizationPayload,
  getDelegationStatus,
  inspectDelegationCode,
  signAuthorizationTuple,
  verifyAuthorizationTuple,
} from '../bridges/eip7702.mjs';
import {
  ERC8004_REGISTRATION_TYPE,
  buildAgentRegistration,
  createAgentAttestation,
  encodeGiveFeedbackCall,
  encodeRegisterAgentCall,
  encodeSetAgentURICall,
  evaluateReputationGate,
  validateAgentRegistration,
  verifyAgentAttestation,
} from '../bridges/erc8004.mjs';
import { createEip1193Provider } from '../bridges/eip1193.mjs';

const OWNER_PRIV = '0x' + '11'.repeat(32);
const OWNER_ADDR = privateToAddress(OWNER_PRIV);
const AA = '0x2222222222222222222222222222222222222222';
const DEST = '0x3333333333333333333333333333333333333333';
const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const VALIDATOR = '0x4444444444444444444444444444444444444444';
const SPEND_HOOK = '0x5555555555555555555555555555555555555555';
const DELEGATE_IMPL = '0x6666666666666666666666666666666666666666';
const SESSION_KEY_1 = '0x7777777777777777777777777777777777777777';
const SESSION_KEY_2 = '0x8888888888888888888888888888888888888888';

function mkTempHome() {
  return mkdtempSync(join(tmpdir(), 'bs-phase11-'));
}

function writeOwnerKeystore(homeDir, pass = 'test-pass-phase11') {
  const ksFile = join(homeDir, 'keystore.json');
  const pwFile = join(homeDir, 'pass.txt');
  const ks = encryptKeystore(OWNER_PRIV, pass, OWNER_ADDR);
  writeFileSync(ksFile, JSON.stringify(ks) + '\n', { mode: 0o600 });
  writeFileSync(pwFile, pass + '\n', { mode: 0o600 });
  chmodSync(ksFile, 0o600);
  chmodSync(pwFile, 0o600);
  return { ksFile, pwFile, owner: OWNER_ADDR };
}

function makeErc20Op(token, to, amount, nonce = 0n) {
  return {
    sender: AA,
    nonce,
    initCode: '0x',
    callData: encodeExecute(token, 0n, encodeTransfer(to, amount)),
    callGasLimit: 100_000n,
    verificationGasLimit: 100_000n,
    preVerificationGas: 50_000n,
    maxFeePerGas: 1_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: PLACEHOLDER_ECDSA,
  };
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ============================================================================
// 1. Structured Telemetry & Strict Secret Redaction
// ============================================================================

test('telemetry: spans, counters, latency histograms, OTLP export, and strict secret redaction', () => {
  const homeDir = mkTempHome();
  resetInMemoryMetrics();
  try {
    const fakeSig = '0x' + 'ab'.repeat(65);
    const fakePriv = '0x' + 'de'.repeat(32);
    const fakeAlchUrl = 'https://eth-mainnet.g.alchemy.com/v2/SUPER_SECRET_ALCH_KEY_999';
    const fakeBearer = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload';
    const fakeGh = 'ghp_1234567890abcdefghijklmnop';

    const circular = { ok: true, api_key: 'top-secret-key' };
    circular.self = circular;

    const span = startSpan('test.op', {
      homeDir,
      attributes: {
        private_key: fakePriv,
        passphrase: 'my-secret-passphrase',
        mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
        raw_signature: fakeSig,
        rpc_url: fakeAlchUrl,
        header: fakeBearer,
        note: `leaked ${fakeGh} and https://api.example.com?api_key=XYZ999`,
        nested: circular,
        amount_wei: 123456789n,
      },
    });
    const recorded = span.end({ status: 'OK', durationMs: 12.5 });

    assert.equal(recorded.schema, 'otlp/v1');
    assert.equal(recorded.attributes.private_key, '[REDACTED]');
    assert.equal(recorded.attributes.passphrase, '[REDACTED]');
    assert.equal(recorded.attributes.mnemonic, '[REDACTED]');
    assert.equal(recorded.attributes.raw_signature, '[REDACTED]');
    assert.equal(recorded.attributes.amount_wei, '123456789');
    assert.equal(recorded.attributes.nested.api_key, '[REDACTED]');
    assert.equal(recorded.attributes.nested.self, '[CIRCULAR]');

    // Verify raw file on disk contains ZERO secret substrings.
    const rawDisk = readFileSync(telemetryPath(homeDir), 'utf8');
    for (const secret of [
      fakePriv,
      fakeSig,
      'my-secret-passphrase',
      'abandon abandon',
      'SUPER_SECRET_ALCH_KEY_999',
      'secretpayload',
      fakeGh,
      'XYZ999',
      'top-secret-key',
    ]) {
      assert.ok(!rawDisk.includes(secret), `Secret leaked to telemetry.jsonl: ${secret}`);
    }

    // Exercise policy, simulation, gas, and breaker telemetry recorders.
    recordPolicyDecision({ decision: 'allow', chainId: 1, durationMs: 2 }, { homeDir });
    recordPolicyDecision({ decision: 'deny', chainId: 8453, reason: 'cap exceeded', durationMs: 3 }, { homeDir });
    recordSimulationOutcome({ outcome: 'pass', chainId: 1, durationMs: 15 }, { homeDir });
    recordSimulationOutcome({ outcome: 'revert', chainId: 8453, durationMs: 20, reason: 'OutOfGas' }, { homeDir });
    recordGasSpent({ gasWei: 500_000n, relayerGasWei: 100_000n, chainId: 8453 }, { homeDir });
    recordBreakerEvent({ state: 'TRIPPED', rule: 'freeze_all', actor: 'operator' }, { homeDir });

    const snap = getMetricsSnapshot();
    assert.equal(snap.policyDecisions.allow, 1);
    assert.equal(snap.policyDecisions.deny, 1);
    assert.equal(snap.simulationOutcomes.pass, 1);
    assert.equal(snap.simulationOutcomes.revert, 1);
    assert.equal(snap.breakerTrips, 1);
    assert.equal(snap.breakerByRule.freeze_all, 1);
    assert.equal(snap.gasSpentWeiTotal, '500000');
    assert.equal(snap.gasSpentWeiByChain['8453'], '500000');
    assert.equal(snap.relayerGasWeiTotal, '100000');
    assert.ok(snap.latencies['test.op'].count >= 1);

    const list = readTelemetry({ homeDir, recordType: 'span' });
    assert.ok(list.length >= 5);

    const otlp = exportOtlpJson({ homeDir });
    assert.equal(otlp.resourceSpans.length, 1);
    assert.ok(otlp.resourceSpans[0].scopeSpans[0].spans.length >= 5);
    assert.equal(otlp.resourceMetrics.length, 1);
    assert.equal(otlp.resourceMetrics[0].scopeMetrics[0].metrics.length, 4);

    // Direct redact helper check for raw signature string even under neutral key.
    assert.equal(redactTelemetryValue(fakeSig, 'payload'), '[REDACTED_SIGNATURE]');
    assert.equal(redactAttributes({ auth_token: 'abc' }).auth_token, '[REDACTED]');
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. One-Click Cross-Chain Freeze-All
// ============================================================================

test('freeze-all: trips root+namespace breakers, tombstones sessions, bumps epoch, and builds 5-chain payloads', async () => {
  const homeDir = mkTempHome();
  const prevHome = process.env.BLACKSMITH_HOME;
  process.env.BLACKSMITH_HOME = homeDir;
  try {
    // Seed a namespace directory so freeze-all discovers and trips it too.
    const nsDir = join(homeDir, 'namespaces', 'trader-bot');
    writeFileSync(join(homeDir, 'sessions.json'), JSON.stringify({ sessions: [] }) + '\n', { mode: 0o600 });
    // Also create namespace dir
    rmSync(nsDir, { recursive: true, force: true });
    const { mkdirSync } = await import('node:fs');
    mkdirSync(nsDir, { recursive: true });

    const broadcastSeen = [];
    const res = await executeFreezeAll({
      reason: 'Compromised agent key detected',
      actor: 'security-ops',
      account: AA,
      extraSessions: [SESSION_KEY_1, SESSION_KEY_2],
      validator: VALIDATOR,
      spendHook: SPEND_HOOK,
      invalidateNonce: 42n,
      homeDir,
      broadcastFn: async (payload) => {
        broadcastSeen.push(payload.chainId);
        return { simulated: true, chainId: payload.chainId };
      },
    });

    assert.equal(res.ok, true);
    assert.equal(res.breaker.state, 'TRIPPED');
    assert.equal(res.breaker.triggered_rule, 'freeze_all');
    assert.equal(getBreakerState({ homeDir }).state, 'TRIPPED');
    assert.equal(getBreakerState({ homeDir: nsDir }).state, 'TRIPPED');
    assert.ok(res.revocationEpoch >= 1);

    // Tombstone enforcement: both extra sessions must be permanently tombstoned.
    assert.ok(isKeyTombstoned(SESSION_KEY_1, { homeDir }));
    assert.ok(isKeyTombstoned(SESSION_KEY_2, { homeDir }));

    // All 5 configured chains covered.
    assert.deepEqual(res.chains, [1, 8453, 42161, 10, 137]);
    assert.deepEqual(broadcastSeen, [1, 8453, 42161, 10, 137]);
    assert.equal(res.perChainPayloads.length, 5);
    for (const p of res.perChainPayloads) {
      assert.equal(p.account, AA);
      assert.equal(p.erc7579.validator, VALIDATOR);
      assert.equal(p.erc7579.spendHook, SPEND_HOOK);
      assert.ok(p.erc7579.bumpEpochCallData.startsWith('0x'));
      assert.ok(p.erc7579.pauseHookCallData.startsWith('0x'));
      assert.equal(p.kernelV2.invalidateNonce, '42');
      assert.ok(p.kernelV2.invalidateNonceCallData.startsWith('0x'));
      assert.equal(p.kernelV2.disableSessions.length, 2);
      assert.ok(p.kernelV2.batchDisableCallData.startsWith('0x'));
    }

    // Exercise panic-cli freeze-all subcommand.
    let cliOut = '';
    const exitCode = await runPanicCli(
      ['freeze-all', '--local', '--json', '--chains', '1,8453', '--extra-session', SESSION_KEY_1],
      { stdout: { write: (s) => { cliOut += s; } }, stderr: { write: () => {} } },
    );
    assert.equal(exitCode, 0);
    const parsedCli = JSON.parse(cliOut);
    assert.deepEqual(parsedCli.chains, [1, 8453]);
    assert.equal(parsedCli.breaker.state, 'TRIPPED');

    // Exercise MCP freeze_all and telemetry tools.
    const toolOut = JSON.parse(await callTool('freeze_all', { chains: [1, 42161], reason: 'mcp test' }));
    assert.deepEqual(toolOut.chains, [1, 42161]);
    const telOut = JSON.parse(await callTool('telemetry', { action: 'metrics' }));
    assert.ok(telOut.toolCalls.freeze_all.ok >= 1);

    // Direct buildChainFreezePayloads default covers FREEZE_CHAINS.
    const payloads = buildChainFreezePayloads({ account: AA, sessions: [SESSION_KEY_1] });
    assert.deepEqual(payloads.map((x) => x.chainId), [...FREEZE_CHAINS]);
  } finally {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    rmSync(homeDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Global Cross-Chain USD/ETH Budget Ledger (+ PBT)
// ============================================================================

test('global-budget: blocks L2 fan-out bypass across 5 chains and fails closed on unpriced assets', () => {
  const homeDir = mkTempHome();
  try {
    assert.equal(parseUsdToCents('125.50'), 12550n);
    assert.equal(parseUsdToCents('1000'), 100000n);
    assert.throws(() => parseUsdToCents('10.123'), /at most 2 decimal places/);

    const pol = parsePolicyDocument({
      version: 2,
      max_native_wei: (10n * 10n ** 18n).toString(),
      max_erc20: { [USDC]: (10_000n * 10n ** 6n).toString() },
      allow_recipients: [DEST, USDC],
      global_budget: {
        enabled: true,
        chains: [1, 8453, 42161, 10, 137],
        max_usd_per_op: '500.00',
        windows: {
          '24h': {
            max_usd: '1000.00',
            max_eth_wei: (2n * 10n ** 18n).toString(),
          },
        },
        prices_usd_cents: {
          native: 300000, // $3,000 / ETH
          '137:native': 50, // $0.50 / POL
          [USDC]: { usd_cents: 100, decimals: 6 }, // $1.00 / USDC
        },
        fail_closed_unpriced: true,
      },
    });

    const now = 1_750_000_000_000;

    // Op 1: $400 USDC on Ethereum (chain 1) -> allowed (total $400).
    const op1 = makeErc20Op(USDC, DEST, 400n * 10n ** 6n, 1n);
    const h1 = hashUserOp(op1, 1);
    assert.equal(reserveSpend(op1, h1, pol, true, { homeDir, chainId: 1, now }), '');

    // Op 2: $400 USDC on Base (chain 8453) -> allowed (total $800 across chains).
    const op2 = makeErc20Op(USDC, DEST, 400n * 10n ** 6n, 2n);
    const h2 = hashUserOp(op2, 8453);
    assert.equal(reserveSpend(op2, h2, pol, true, { homeDir, chainId: 8453, now: now + 1000 }), '');

    // Op 3: $400 USDC on Arbitrum (chain 42161) -> DENIED ($1,200 > $1,000 cross-chain ceiling!).
    const op3 = makeErc20Op(USDC, DEST, 400n * 10n ** 6n, 3n);
    const h3 = hashUserOp(op3, 42161);
    const err3 = reserveSpend(op3, h3, pol, false, { homeDir, chainId: 42161, now: now + 2000 });
    assert.match(err3, /cross-chain global_budget 24h USD spend/);

    // Op 4: $150 USDC on Optimism (chain 10) -> allowed ($950 <= $1,000).
    const op4 = makeErc20Op(USDC, DEST, 150n * 10n ** 6n, 4n);
    const h4 = hashUserOp(op4, 10);
    assert.equal(reserveSpend(op4, h4, pol, true, { homeDir, chainId: 10, now: now + 3000 }), '');

    // Op 5: $60 USDC on Polygon (chain 137) -> DENIED ($1,010 > $1,000).
    const op5 = makeErc20Op(USDC, DEST, 60n * 10n ** 6n, 5n);
    const h5 = hashUserOp(op5, 137);
    const err5 = reserveSpend(op5, h5, pol, false, { homeDir, chainId: 137, now: now + 4000 });
    assert.match(err5, /cross-chain global_budget 24h USD spend/);

    // Status breakdown shows per-chain attribution across 1, 8453, and 10.
    const status = getGlobalBudgetStatus({ homeDir, policy: pol, now: now + 5000 });
    assert.equal(status.enabled, true);
    assert.equal(status.windows['24h'].ops, 3);
    assert.ok(status.windows['24h'].byChain['1']);
    assert.ok(status.windows['24h'].byChain['8453']);
    assert.ok(status.windows['24h'].byChain['10']);

    // Fail-closed on unpriced ERC-20 token.
    const unpricedTok = '0x9999999999999999999999999999999999999999';
    const polUnpriced = parsePolicyDocument({
      version: 2,
      max_native_wei: (10n * 10n ** 18n).toString(),
      max_erc20: { [unpricedTok]: (1000n * 10n ** 18n).toString() },
      allow_recipients: [DEST, unpricedTok],
      global_budget: {
        enabled: true,
        windows: { '24h': { max_usd: '500.00' } },
        prices_usd_cents: { native: 300000 },
        fail_closed_unpriced: true,
      },
    });
    const opUnpriced = makeErc20Op(unpricedTok, DEST, 10n * 10n ** 18n, 6n);
    const errUnpriced = reserveSpend(opUnpriced, hashUserOp(opUnpriced, 1), polUnpriced, false, {
      homeDir,
      chainId: 1,
      now: now + 6000,
    });
    assert.match(errUnpriced, /cannot price asset.*fail-closed/);

    // Ceil division check: 1 wei of ETH at $3,000/ETH rounds up to 1 cent (never 0).
    const tinyVal = computeMoveValuation(
      { native: 1n, relayerGasWei: 0n, spent: [], allow: [] },
      { chainId: 1, globalBudget: pol.global_budget },
    );
    assert.equal(tinyVal.usdCents, 1n);
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

test('PBT: global cross-chain budget conservation invariant across 250 randomized 5-chain sequences', () => {
  const homeDir = mkTempHome();
  const rng = mulberry32(0x20261223);
  try {
    const capCents = 100_000n; // $1,000.00
    const pol = parsePolicyDocument({
      version: 2,
      max_native_wei: (100n * 10n ** 18n).toString(),
      max_erc20: { [USDC]: (1_000_000n * 10n ** 6n).toString() },
      allow_recipients: [DEST, USDC],
      global_budget: {
        enabled: true,
        chains: [1, 8453, 42161, 10, 137],
        windows: { '1h': { max_usd_cents: capCents.toString() } },
        prices_usd_cents: {
          native: 300000,
          '137:native': 50,
          [USDC]: { usd_cents: 100, decimals: 6 },
        },
      },
    });

    const chains = [1, 8453, 42161, 10, 137];
    let now = 1_750_100_000_000;
    const accepted = []; // { ts, usdCents }

    for (let i = 0; i < 250; i++) {
      now += Math.floor(rng() * 120_000); // advance 0..120s
      const cid = chains[Math.floor(rng() * chains.length)];
      const dollars = BigInt(1 + Math.floor(rng() * 300)); // $1..$300
      const op = makeErc20Op(USDC, DEST, dollars * 10n ** 6n, BigInt(i + 1));
      const h = hashUserOp(op, cid);
      const err = reserveSpend(op, h, pol, true, { homeDir, chainId: cid, now, skipTelemetry: true });
      const activeSum = accepted
        .filter((e) => e.ts >= now - 3600_000)
        .reduce((acc, e) => acc + e.usdCents, 0n);

      if (!err) {
        const val = checkGlobalBudget({
          homeDir,
          move: { native: 250_000n * 1_000_000_000n, relayerGasWei: 0n, spent: [[USDC, dollars * 10n ** 6n]], allow: [] },
          policy: pol,
          chainId: cid,
          now,
        });
        accepted.push({ ts: now, usdCents: val.valuation.usdCents });
        assert.ok(activeSum + val.valuation.usdCents <= capCents, 'Cross-chain rolling budget cap violated!');
      }
    }
    assert.ok(accepted.length > 0);
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. Standards Bridges (ERC-7715, EIP-7702, ERC-8004, EIP-1193)
// ============================================================================

test('bridge/erc7715: grantPermissions <-> Policy v2 round-trip, fail-closed validation, and grant-scoped revoke', () => {
  const homeDir = mkTempHome();
  const nowSec = 1_750_000_000;
  try {
    const grantReq = {
      chainId: 8453,
      address: AA,
      expiry: nowSec + 86400,
      signer: { type: 'account', data: { id: SESSION_KEY_1 } },
      permissions: [
        {
          type: 'native-token-periodic',
          data: { periodAmount: (10n ** 17n).toString(), periodDuration: 3600, recipient: DEST },
        },
        {
          type: 'erc20-token-periodic',
          data: { tokenAddress: USDC, periodAmount: (500n * 10n ** 6n).toString(), periodDuration: 86400, recipient: DEST },
        },
        {
          type: 'contract-call',
          data: {
            address: USDC,
            calls: [{ selector: '0xa9059cbb', maxValue: '0' }],
          },
        },
      ],
    };

    const translated = grantPermissionsToPolicy(grantReq, { nowSec });
    assert.equal(translated.chainId, 8453);
    assert.equal(translated.policy.version, 2);
    assert.equal(translated.policy.windows['1h'].max_native_wei, 10n ** 17n);
    assert.equal(translated.policy.windows['1d'].max_erc20[USDC], 500n * 10n ** 6n);
    assert.ok(translated.policy.contracts[USDC].selectors['a9059cbb']);
    assert.ok(translated.sessionPermissions.length >= 1);

    // Round-trip back to ERC-7715 grant format.
    const roundTripped = policyToGrantPermissions(translated.policy, {
      chainId: 8453,
      signerAddress: SESSION_KEY_1,
      account: AA,
      expiry: nowSec + 86400,
    });
    assert.equal(roundTripped.chainId, '0x2105');
    const reimport = grantPermissionsToPolicy(roundTripped, { nowSec }).policy;
    assert.equal(reimport.max_native_wei, translated.policy.max_native_wei);
    assert.deepEqual(reimport.max_erc20, translated.policy.max_erc20);
    assert.ok(roundTripped.permissions.some((p) => p.type === 'native-token-periodic'));
    assert.ok(roundTripped.permissions.some((p) => p.type === 'erc20-token-periodic'));
    assert.ok(roundTripped.permissions.some((p) => p.type === 'contract-call'));

    // Fail-closed on unsupported permission type and past expiry.
    assert.throws(
      () => grantPermissionsToPolicy({ ...grantReq, permissions: [{ type: 'unlimited-sudo', data: {} }] }, { nowSec }),
      /unsupported permission type/,
    );
    assert.throws(
      () => grantPermissionsToPolicy({ ...grantReq, expiry: nowSec - 10 }, { nowSec }),
      /future Unix timestamp/,
    );

    // Full JSON-RPC grant + revoke handler lifecycle.
    const authority = { principal: 'test-app', chainId: 8453, account: AA,
      approve: g => g.signerAddress === SESSION_KEY_1 && g.expiry === grantReq.expiry && !!g.rawPolicy };
    assert.throws(() => handleWalletGrantPermissions(grantReq, { homeDir, now: nowSec * 1000 }), /approval/);
    const granted = handleWalletGrantPermissions(grantReq, { homeDir, now: nowSec * 1000, authority });
    assert.throws(() => handleWalletRevokePermissions(granted, {
      homeDir, authority: { ...authority, principal: 'other' },
    }), /approval/);
    assert.ok(granted.permissionsContext.startsWith('0x'));

    const revoked = handleWalletRevokePermissions(
      { permissionsContext: granted.permissionsContext },
      { homeDir, now: nowSec * 1000 + 5000, validator: VALIDATOR, authority },
    );
    assert.equal(revoked.ok, true);
    assert.equal(revoked.tombstonedSigner, null);
    assert.ok(revoked.disableCallData.startsWith('0x'));
    assert.ok(revoked.bumpEpochCallData.startsWith('0x'));
    assert.equal(isKeyTombstoned(SESSION_KEY_1, { homeDir }), null);
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

test('bridge/eip7702: delegation code inspection, RLP authorization hash, signing & adversarial verification', async () => {
  const homeDir = mkTempHome();
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  try {
    const { ksFile, pwFile, owner } = writeOwnerKeystore(homeDir);

    // Code inspection
    const delegatedCode = '0xef0100' + DELEGATE_IMPL.slice(2);
    assert.deepEqual(inspectDelegationCode(delegatedCode), {
      isDelegated: true,
      delegate: DELEGATE_IMPL,
      isCleared: false,
      codeSize: 23,
    });
    assert.equal(inspectDelegationCode('0x').isCleared, true);
    assert.equal(inspectDelegationCode('0x60016000').isDelegated, false);

    // Policy gate integration
    const pol = parsePolicyDocument({
      version: 2,
      deny_eip7702_recipients: true,
      allow_eip7702_delegates: [DELEGATE_IMPL],
    });
    const okStatus = await getDelegationStatus(DEST, {
      getCode: async () => delegatedCode,
      chainId: 1,
      policy: pol,
    });
    assert.equal(okStatus.isDelegated, true);
    assert.equal(okStatus.policyAllowed, true);

    const blockedStatus = await getDelegationStatus(DEST, {
      getCode: async () => '0xef0100' + '99'.repeat(20),
      chainId: 1,
      policy: pol,
    });
    assert.equal(blockedStatus.isDelegated, true);
    assert.equal(blockedStatus.policyAllowed, false);

    // Exact EIP-7702 RLP magic prefix 0x05 + deterministic hash
    const payload = encodeAuthorizationPayload({ chainId: 1, address: DELEGATE_IMPL, nonce: 0 });
    assert.equal(payload[0], 0x05);
    const h = authorizationHash({ chainId: 1, address: DELEGATE_IMPL, nonce: 0 });
    assert.match(h, /^0x[0-9a-f]{64}$/);

    // Sign & verify authorization tuple with real keystore (worker backend)
    const signed = signAuthorizationTuple({
      chainId: 1,
      address: DELEGATE_IMPL,
      nonce: 7,
      keystoreFile: ksFile,
      passwordFile: pwFile,
    });
    const verified = verifyAuthorizationTuple(signed, {
      expectedChainId: 1,
      expectedAuthority: owner,
      policy: pol,
    });
    assert.equal(verified.ok, true, verified.error);
    assert.equal(verified.delegate, DELEGATE_IMPL);

    // Adversarial: wrong chainId rejected
    const badChain = verifyAuthorizationTuple(signed, {
      expectedChainId: 8453,
      expectedAuthority: owner,
      policy: pol,
    });
    assert.equal(badChain.ok, false);
    assert.match(badChain.error, /chainId/);

    // Adversarial: unallowlisted delegate rejected
    const badDelegate = verifyAuthorizationTuple(
      signAuthorizationTuple({ chainId: 1, address: DEST, nonce: 1, keystoreFile: ksFile, passwordFile: pwFile }),
      { expectedChainId: 1, expectedAuthority: owner, policy: pol },
    );
    assert.equal(badDelegate.ok, false);
    assert.match(badDelegate.error, /allow_eip7702_delegates/);

    // Adversarial: high-s malleability rejected
    const highS = {
      ...signed,
      s: '0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140',
    };
    const badS = verifyAuthorizationTuple(highS, { expectedChainId: 1, expectedAuthority: owner, policy: pol });
    assert.equal(badS.ok, false);
    assert.match(badS.error, /low-s/);

    // Clearing delegation to ZERO_ADDR is permitted when signed by authority.
    const clearAuth = signAuthorizationTuple({
      chainId: 1,
      address: ZERO_ADDR,
      nonce: 8,
      keystoreFile: ksFile,
      passwordFile: pwFile,
    });
    const clearOk = verifyAuthorizationTuple(clearAuth, { expectedChainId: 1, expectedAuthority: owner, policy: pol });
    assert.equal(clearOk.ok, true);
    assert.equal(clearOk.isClearing, true);
  } finally {
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
    rmSync(homeDir, { recursive: true, force: true });
  }
});

test('bridge/erc8004: registration validation, ABI encoding, reputation gate, and signed attestation', () => {
  const homeDir = mkTempHome();
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  try {
    const { ksFile, pwFile, owner } = writeOwnerKeystore(homeDir);

    const reg = buildAgentRegistration({
      name: 'Blacksmith Treasury Agent',
      description: 'Bounded autonomous treasury executor',
      account: AA,
      chainId: 8453,
      identityRegistry: VALIDATOR,
      agentId: 42,
      services: [{ name: 'MCP', endpoint: 'https://agent.example.com/mcp', version: '2025-06-18' }],
      policyHash: '0x' + 'aa'.repeat(32),
    });
    assert.equal(reg.type, ERC8004_REGISTRATION_TYPE);
    assert.equal(reg.registrations[0].agentRegistry, `eip155:8453:${VALIDATOR}`);

    const val = validateAgentRegistration(reg);
    assert.equal(val.ok, true);

    // Reject unsafe javascript: URI
    assert.throws(
      () =>
        buildAgentRegistration({
          name: 'Evil',
          account: AA,
          image: 'javascript:alert(1)',
        }),
      /unsafe image URI/,
    );
    const badDoc = validateAgentRegistration({
      type: ERC8004_REGISTRATION_TYPE,
      name: 'Evil',
      services: [{ name: 'web', endpoint: 'javascript:alert(1)' }],
    });
    assert.equal(badDoc.ok, false);

    // ABI encoders
    assert.ok(encodeRegisterAgentCall({ agentURI: 'ipfs://QmExampleHash123' }).startsWith('0x'));
    assert.ok(encodeSetAgentURICall({ agentId: 42, agentURI: 'https://example.com/agent.json' }).startsWith('0x'));
    assert.ok(
      encodeGiveFeedbackCall({
        agentId: 42,
        value: 95,
        valueDecimals: 0,
        tag1: 'reliable',
        tag2: 'treasury',
        feedbackURI: 'ipfs://QmFeedback123',
      }).startsWith('0x'),
    );

    // Reputation gate
    assert.equal(evaluateReputationGate({ agentId: 42, score: 90, feedbackCount: 5, minScore: 80, minFeedbackCount: 3 }).allowed, true);
    assert.equal(evaluateReputationGate({ agentId: 42, score: 50, feedbackCount: 5, minScore: 80 }).allowed, false);
    assert.equal(evaluateReputationGate({ agentId: 42, score: 99, feedbackCount: 1, minScore: 80, minFeedbackCount: 5 }).allowed, false);
    assert.equal(evaluateReputationGate({ agentId: 42, score: 99, feedbackCount: 10, denyAgentIds: ['42'] }).allowed, false);

    // Signed attestation + tamper detection
    const att = createAgentAttestation({
      registration: reg,
      reputation: { score: 95, feedbackCount: 12 },
      policyHash: '0x' + 'aa'.repeat(32),
      auditHeadHash: '0x' + 'bb'.repeat(32),
      signer: owner,
      keystoreFile: ksFile,
      passwordFile: pwFile,
    });
    assert.equal(verifyAgentAttestation(att, { expectedSigner: owner }).ok, true);

    const tampered = { ...att, policyHash: '0x' + 'cc'.repeat(32) };
    assert.equal(verifyAgentAttestation(tampered, { expectedSigner: owner }).ok, false);
  } finally {
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
    rmSync(homeDir, { recursive: true, force: true });
  }
});

test('bridge/eip1193: routes eth_sendTransaction & wallet_sendCalls through policy, sim, WYSIWYS, HITL & global budget', async () => {
  const homeDir = mkTempHome();
  try {
    const pol = parsePolicyDocument({
      version: 2,
      max_native_wei: (5n * 10n ** 18n).toString(),
      allow_recipients: [DEST],
      require_approval_above: { native_wei: (10n ** 18n).toString() },
      global_budget: {
        enabled: true,
        windows: { '24h': { max_eth_wei: (2n * 10n ** 18n).toString() } },
        prices_usd_cents: { native: 300000 },
      },
    });

    const submittedOps = [];
    const provider = createEip1193Provider({
      account: AA,
      chainId: 1,
      policy: pol,
      homeDir,
      simulateFn: async ({ op }) => ({ ok: true, diff: { nativeOut: '0' }, op }),
      signAndSubmit: async ({ userOpHash, wysiwys }) => {
        submittedOps.push({ userOpHash, wysiwysHash: wysiwys.summaryHash });
        return { txHash: userOpHash };
      },
      rpcCall: async (method) => (method === 'eth_blockNumber' ? '0x100' : null),
    });

    assert.equal(await provider.request({ method: 'eth_chainId' }), '0x1');
    assert.equal(await provider.request({ method: 'net_version' }), '1');
    assert.deepEqual(await provider.request({ method: 'eth_accounts' }), [AA]);
    assert.equal(await provider.request({ method: 'eth_blockNumber' }), '0x100');

    // Chain switch emits chainChanged and rejects unsupported chains.
    const events = [];
    provider.on('chainChanged', (cid) => events.push(cid));
    await provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x2105' }] });
    assert.equal(await provider.request({ method: 'eth_chainId' }), '0x2105');
    assert.deepEqual(events, ['0x2105']);
    await assert.rejects(
      () => provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x999999' }] }),
      (e) => e.code === 4902,
    );

    // Allowed eth_sendTransaction (0.1 ETH to allowlisted DEST) -> succeeds with WYSIWYS hash.
    const txHash = await provider.request({
      method: 'eth_sendTransaction',
      params: [{ from: AA, to: DEST, value: '0x' + (10n ** 17n).toString(16), data: '0x' }],
    });
    assert.match(txHash, /^0x[0-9a-f]{64}$/);
    assert.equal(submittedOps.length, 1);
    assert.match(submittedOps[0].wysiwysHash, /^0x[0-9a-f]{64}$/);

    // EIP-5792 wallet_sendCalls batch -> succeeds & queryable via wallet_getCallsStatus.
    const batchRes = await provider.request({
      method: 'wallet_sendCalls',
      params: [
        {
          version: '1.0',
          chainId: '0x2105',
          from: AA,
          calls: [
            { to: DEST, value: '0x' + (5n * 10n ** 16n).toString(16), data: '0x' },
            { to: DEST, value: '0x' + (5n * 10n ** 16n).toString(16), data: '0x' },
          ],
        },
      ],
    });
    assert.match(batchRes.id, /^0x[0-9a-f]{64}$/);
    const status = await provider.request({ method: 'wallet_getCallsStatus', params: [batchRes.id] });
    assert.equal(status.id, batchRes.id);
    assert.deepEqual(status.receipts, []);
    assert.equal(status.status, 'PENDING');
    const noBackend = createEip1193Provider({ account: AA, homeDir, policy: pol, live: true });
    await assert.rejects(() => noBackend.request({
      method: 'eth_sendTransaction', params: [{ from: AA, to: DEST, value: '0x1' }],
    }), /requires a backend/);

    // HITL approval gate triggers 4001 with wysiwysHash when exceeding require_approval_above (1.5 ETH > 1 ETH).
    await assert.rejects(
      () =>
        provider.request({
          method: 'eth_sendTransaction',
          params: [{ from: AA, to: DEST, value: '0x' + (15n * 10n ** 17n).toString(16), data: '0x' }],
        }),
      (e) => e.code === 4001 && e.data && e.data.code === 'APPROVAL_REQUIRED' && /^0x[0-9a-f]{64}$/.test(e.data.wysiwysHash),
    );

    // Unallowlisted recipient denied by Policy v2.
    await assert.rejects(
      () =>
        provider.request({
          method: 'eth_sendTransaction',
          params: [{ from: AA, to: '0x9999999999999999999999999999999999999999', value: '0x1', data: '0x' }],
        }),
      (e) => e.code === 4001,
    );

    // Unsupported method returns EIP-1193 4200.
    await assert.rejects(
      () => provider.request({ method: 'eth_signRawArbitraryUnsafe' }),
      (e) => e.code === 4200,
    );
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. signerd IPC wiring for telemetry.*, budget.status, and freeze.all
// ============================================================================

test('signerd IPC: telemetry.*, budget.status, and freeze.all work over Unix socket', async () => {
  const homeDir = mkTempHome();
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevSock = process.env.BLACKSMITH_SIGNERD_SOCK;
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_HOME = homeDir;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';

  const sockPath = join(homeDir, 'signerd.sock');
  process.env.BLACKSMITH_SIGNERD_SOCK = sockPath;

  let daemon = null;
  try {
    const { ksFile, pwFile, owner } = writeOwnerKeystore(homeDir);
    const polFile = join(homeDir, 'policy.json');
    writeFileSync(
      polFile,
      JSON.stringify({
        version: 2,
        max_native_wei: (5n * 10n ** 18n).toString(),
        allow_recipients: [DEST],
        global_budget: {
          enabled: true,
          windows: { '24h': { max_usd: '1000.00' } },
          prices_usd_cents: { native: 300000 },
        },
      }) + '\n',
      { mode: 0o600 },
    );
    signPolicyFile({ policyFile: polFile, keystoreFile: ksFile, passwordFile: pwFile, version: 1 });

    daemon = await startSignerd({
      socketPath: sockPath,
      expectedOwner: owner,
      requireSignedPolicy: true,
      skipIntegrityCheck: true,
    });

    const budget = await signerdCall('budget.status', {});
    assert.equal(budget.enabled, true);
    assert.deepEqual(budget.chains, [1, 8453, 42161, 10, 137]);

    const freeze = await signerdCall('freeze.all', {
      account: AA,
      extraSessions: [SESSION_KEY_1],
      reason: 'signerd ipc freeze test',
    });
    assert.equal(freeze.ok, true);
    assert.equal(freeze.breaker.state, 'TRIPPED');
    assert.deepEqual(freeze.chains, [1, 8453, 42161, 10, 137]);

    const metrics = await signerdCall('telemetry.metrics', {});
    assert.ok(metrics.signerdRequests['budget.status'].ok >= 1);
    assert.ok(metrics.signerdRequests['freeze.all'].ok >= 1);

    const otlp = await signerdCall('telemetry.export', {});
    assert.equal(otlp.resourceSpans.length, 1);
  } finally {
    if (daemon) await daemon.close();
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevSock === undefined) delete process.env.BLACKSMITH_SIGNERD_SOCK;
    else process.env.BLACKSMITH_SIGNERD_SOCK = prevSock;
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
    rmSync(homeDir, { recursive: true, force: true });
  }
});
