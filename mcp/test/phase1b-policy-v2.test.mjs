import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  encodeExecute,
  encodeTransfer,
} from '../../onchain-ui/kernel.mjs';
import { setRpcUrl } from '../../onchain-ui/rpc.mjs';
import {
  loadPolicy,
  parseDurationSeconds,
  policyCanonicalHash,
  policyCheck,
  reserveSpend,
  sessionCovers,
  signPolicyFile,
} from '../policy.mjs';
import {
  compilePolicyToSessionPerms,
  encodePermissionProof,
  permissionLeaf,
  sessionMerkle,
} from '../session-merkle.mjs';
import { sessionCreate, sessionLock, sessionUnlock, unlockedSession } from '../session.mjs';
import { keystoreLock, withPasswordFile, writeKeystore } from '../keystore.mjs';
import { signUserOp } from '../aa-sign.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';

const OWNER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const AA = '0x2222222222222222222222222222222222222222';
const DEST_A = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const DEST_B = '0x3333333333333333333333333333333333333333';
const ATTACKER = '0x9999999999999999999999999999999999999999';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const ROUTER = '0x4444444444444444444444444444444444444444';

const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrWord = (a) => String(a).replace(/^0x/i, '').toLowerCase().padStart(64, '0');

function withTempHome(t) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p1b-'));
  const keys = [
    'BLACKSMITH_HOME',
    'BLACKSMITH_POLICY',
    'BLACKSMITH_KEYSTORE',
    'BLACKSMITH_SESSIONS',
    'BLACKSMITH_KEYSTORE_PASS_FILE',
  ];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_POLICY = join(dir, 'policy.json');
  process.env.BLACKSMITH_KEYSTORE = join(dir, 'keystore.json');
  process.env.BLACKSMITH_SESSIONS = join(dir, 'sessions.json');
  const passFile = join(dir, 'passphrase');
  writeFileSync(passFile, 'p1b-pass\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  t.after(() => {
    keystoreLock();
    sessionLock();
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function writePolicy(doc) {
  writeFileSync(process.env.BLACKSMITH_POLICY, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
  return loadPolicy();
}

test('Policy v2 schema: strict fail-closed validation, v1 backwards compat, and policy.json.sig parity', (t) => {
  withTempHome(t);
  writeKeystore(OWNER_KEY, 'p1b-pass');

  assert.equal(parseDurationSeconds('60s'), 60);
  assert.equal(parseDurationSeconds('15m'), 900);
  assert.equal(parseDurationSeconds('1h'), 3600);
  assert.equal(parseDurationSeconds('24h'), 86400);
  assert.equal(parseDurationSeconds('7d'), 604800);
  assert.throws(() => parseDurationSeconds('0h'), /must be positive/);
  assert.throws(() => parseDurationSeconds('2w'), /invalid duration/);

  // v1 policy loads cleanly with defaults.
  const v1 = writePolicy({
    max_native_wei: '1000',
    allow_recipients: [DEST_A],
  });
  assert.equal(v1.version, 1);
  assert.equal(v1.max_native_wei, 1000n);

  // v2 policy rejects unrecognized keys (fail-closed against typos).
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ version: 2, max_natve_wei: '1000', allow_recipients: [DEST_A] }),
  );
  assert.throws(() => loadPolicy(), /unrecognized key "max_natve_wei"/);

  // Signed v2 policy preserves canonical hash verification.
  const v2Doc = {
    version: 2,
    max_native_wei: '5000',
    allow_recipients: [DEST_A, USDC],
    max_erc20: { [USDC.toLowerCase()]: '10000000' },
    windows: { '1h': { max_native_wei: '2000' }, '24h': { max_native_wei: '4000' } },
  };
  writeFileSync(process.env.BLACKSMITH_POLICY, JSON.stringify(v2Doc, null, 2));
  const sig = withPasswordFile((pw) => signPolicyFile({ passwordFile: pw }));
  assert.equal(sig.hash, policyCanonicalHash(v2Doc));
  const loaded = loadPolicy({ requireSignedPolicy: true });
  assert.equal(loaded.version, 2);
  assert.equal(loaded.signed, true);
});

test('Policy v2 rolling windows: hourly/daily/custom caps decay over time while lifetime cap stays monotonic', (t) => {
  withTempHome(t);
  const pol = writePolicy({
    version: 2,
    max_native_wei: '5000',
    allow_recipients: [DEST_A, USDC],
    max_erc20: { [USDC.toLowerCase()]: '5000' },
    windows: {
      '1h': { max_native_wei: '1500', max_erc20: { [USDC.toLowerCase()]: '1000' } },
      '24h': { max_native_wei: '3000' },
      '300s': { max_native_wei: '1000' },
    },
  });

  const t0 = 1_700_000_000_000;
  const op800 = { sender: AA, callData: encodeExecute(DEST_A, 800n, '0x') };
  const op300 = { sender: AA, callData: encodeExecute(DEST_A, 300n, '0x') };

  // t0: 800 wei passes all windows.
  assert.equal(reserveSpend(op800, '0x' + '01'.repeat(32), pol, true, { now: t0 }), '');
  // t0 + 10s: +300 = 1100 exceeds 300s window (1000).
  assert.match(
    reserveSpend(op300, '0x' + '02'.repeat(32), pol, true, { now: t0 + 10_000 }),
    /rolling 300s native/,
  );
  // t0 + 301s: 300s window rolled off, 800 + 300 = 1100 fits inside 1h (1500).
  assert.equal(reserveSpend(op300, '0x' + '02'.repeat(32), pol, true, { now: t0 + 301_000 }), '');
  // t0 + 400s: another 800 would be 1900 > 1h cap (1500).
  assert.match(
    reserveSpend(op800, '0x' + '03'.repeat(32), pol, true, { now: t0 + 400_000 }),
    /rolling 1h native/,
  );
  // t0 + 3700s (after 1h rolled off): 800 fits 1h, total 24h = 1900 <= 3000.
  assert.equal(reserveSpend(op800, '0x' + '03'.repeat(32), pol, true, { now: t0 + 3_700_000 }), '');
  // Add 800 after another hour: total 24h = 2700 <= 3000.
  assert.equal(reserveSpend(op800, '0x' + '04'.repeat(32), pol, true, { now: t0 + 7_400_000 }), '');
  // Add 500 after another hour: 24h would be 3200 > 3000.
  const op500 = { sender: AA, callData: encodeExecute(DEST_A, 500n, '0x') };
  assert.match(
    reserveSpend(op500, '0x' + '05'.repeat(32), pol, true, { now: t0 + 11_100_000 }),
    /rolling 24h native/,
  );
  // After 25h: 24h window rolled off, 500 fits 24h (lifetime = 3200 <= 5000).
  assert.equal(reserveSpend(op500, '0x' + '05'.repeat(32), pol, true, { now: t0 + 90_000_000 }), '');
  // Even after 48h+, lifetime cap (5000) still blocks once lifetime hits 5000.
  const op900 = { sender: AA, callData: encodeExecute(DEST_A, 900n, '0x') };
  assert.equal(reserveSpend(op900, '0x' + '06'.repeat(32), pol, true, { now: t0 + 180_000_000 }), '');
  assert.equal(reserveSpend(op900, '0x' + '07'.repeat(32), pol, true, { now: t0 + 270_000_000 }), '');
  assert.match(
    reserveSpend(op300, '0x' + '08'.repeat(32), pol, true, { now: t0 + 360_000_000 }),
    /lifetime native/,
  );
});

test('Policy v2 rate limits: global, cooldown, per-chain, and per-session isolation', (t) => {
  withTempHome(t);
  const pol = writePolicy({
    version: 2,
    max_native_wei: '100000',
    allow_recipients: [DEST_A],
    rate_limits: {
      max_ops_per_hour: 4,
      min_seconds_between_ops: 30,
      per_chain: {
        1: { max_ops_per_hour: 2 },
        8453: { max_ops_per_hour: 3 },
      },
      per_session: {
        interval_seconds: 600,
        max_ops: 2,
      },
    },
  });

  const t0 = 1_700_000_000_000;
  const op = { sender: AA, callData: encodeExecute(DEST_A, 10n, '0x') };
  const s1 = '0x1111111111111111111111111111111111111111';
  const s2 = '0x2222222222222222222222222222222222222222';

  // Op 1 on chain 1, session s1
  assert.equal(reserveSpend(op, '0x' + '11'.repeat(32), pol, true, { now: t0, chainId: 1, session: s1 }), '');

  // Cooldown blocks op within 30s
  assert.match(
    reserveSpend(op, '0x' + '12'.repeat(32), pol, true, { now: t0 + 10_000, chainId: 1, session: s1 }),
    /rate limit cooldown/,
  );

  // Op 2 on chain 1, session s1 after 35s
  assert.equal(reserveSpend(op, '0x' + '12'.repeat(32), pol, true, { now: t0 + 35_000, chainId: 1, session: s1 }), '');

  // Chain 1 hit its per-chain limit (2/hr)
  assert.match(
    reserveSpend(op, '0x' + '13'.repeat(32), pol, true, { now: t0 + 70_000, chainId: 1, session: s2 }),
    /rate limit exceeded \(chain 1/,
  );

  // Chain 8453 still has quota, but session s1 hit its per-session limit (2 per 600s)
  assert.match(
    reserveSpend(op, '0x' + '13'.repeat(32), pol, true, { now: t0 + 70_000, chainId: 8453, session: s1 }),
    /rate limit exceeded \(session/,
  );

  // Chain 8453 + session s2 succeeds (global 3/4)
  assert.equal(reserveSpend(op, '0x' + '13'.repeat(32), pol, true, { now: t0 + 70_000, chainId: 8453, session: s2 }), '');
  // Global 4/4 succeeds
  assert.equal(reserveSpend(op, '0x' + '14'.repeat(32), pol, true, { now: t0 + 110_000, chainId: 8453, session: s2 }), '');
  // Global 5th in 1h is rejected
  assert.match(
    reserveSpend(op, '0x' + '15'.repeat(32), pol, true, { now: t0 + 150_000, chainId: 8453, session: s2 }),
    /rate limit exceeded \(global/,
  );
});

test('Policy v2 selector & argument trees replace allow_arbitrary_calls with fine-grained arg rules', (t) => {
  withTempHome(t);
  const SWAP_SEL = '0x12345678';
  const pol = writePolicy({
    version: 2,
    max_native_wei: '1000000',
    allow_arbitrary_calls: false,
    contracts: {
      [ROUTER]: {
        selectors: {
          [SWAP_SEL]: {
            max_value_wei: '500',
            args: [
              { offset: 0, type: 'address', op: 'in', value: [DEST_A, DEST_B] },
              { offset: 32, type: 'uint256', op: 'lte', value: '1000' },
              { offset: 64, type: 'uint256', op: 'gte', value: '10' },
            ],
          },
        },
      },
    },
  });

  // Valid swap to DEST_A, amount 500, minOut 50, value 200.
  const okData = SWAP_SEL + addrWord(DEST_A) + word(500n) + word(50n);
  assert.equal(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 200n, okData) }, pol), '');

  // Disallowed recipient arg (ATTACKER not in [DEST_A, DEST_B]).
  const badRecip = SWAP_SEL + addrWord(ATTACKER) + word(500n) + word(50n);
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 0n, badRecip) }, pol), /not in allowed set/);

  // Amount arg > 1000.
  const overAmt = SWAP_SEL + addrWord(DEST_A) + word(1001n) + word(50n);
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 0n, overAmt) }, pol), /exceeds max 1000/);

  // minOut arg < 10.
  const underMin = SWAP_SEL + addrWord(DEST_A) + word(500n) + word(9n);
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 0n, underMin) }, pol), /must be >= 10/);

  // Value > max_value_wei (500).
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 501n, okData) }, pol), /exceeds max_value_wei/);

  // Dirty address high bits on arg 0.
  const dirtyArg = SWAP_SEL + 'deadbeefdeadbeefdeadbeef' + DEST_A.slice(2).toLowerCase() + word(500n) + word(50n);
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 0n, dirtyArg) }, pol), /non-zero upper bits/);

  // Short calldata missing arg at offset 64.
  const shortArg = SWAP_SEL + addrWord(DEST_A) + word(500n);
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 0n, shortArg) }, pol), /too short for argument constraint/);

  // Different selector on ROUTER is still denied.
  assert.match(
    policyCheck({ sender: AA, callData: encodeExecute(ROUTER, 0n, '0xdeadbeef' + word(1n)) }, pol),
    /allow_arbitrary_calls/,
  );
});

test('Policy v2 recipient tiers enforce destination+amount per-op and rolling-window caps', (t) => {
  withTempHome(t);
  const pol = writePolicy({
    version: 2,
    max_native_wei: '10000',
    allow_recipients: [USDC],
    max_erc20: { [USDC.toLowerCase()]: '10000' },
    recipient_tiers: [
      {
        name: 'small-vendor',
        addresses: [DEST_A],
        max_native_per_op_wei: '500',
        max_native_window_wei: { '1h': '800' },
        max_erc20_per_op: { [USDC.toLowerCase()]: '1000' },
        max_erc20_window: { '1h': { [USDC.toLowerCase()]: '1500' } },
      },
      {
        name: 'treasury',
        addresses: [DEST_B],
        max_native_per_op_wei: '5000',
      },
    ],
  });

  const t0 = 1_700_000_000_000;
  // Per-op cap on small-vendor blocks 600 wei, while treasury allows 2000 wei.
  assert.match(
    policyCheck({ sender: AA, callData: encodeExecute(DEST_A, 600n, '0x') }, pol),
    /recipient tier "small-vendor" per-op cap/,
  );
  assert.equal(policyCheck({ sender: AA, callData: encodeExecute(DEST_B, 2000n, '0x') }, pol), '');

  // Rolling 1h native tier cap on small-vendor: 500 + 400 = 900 > 800.
  assert.equal(
    reserveSpend({ sender: AA, callData: encodeExecute(DEST_A, 500n, '0x') }, '0x' + '21'.repeat(32), pol, true, { now: t0 }),
    '',
  );
  assert.match(
    reserveSpend({ sender: AA, callData: encodeExecute(DEST_A, 400n, '0x') }, '0x' + '22'.repeat(32), pol, true, { now: t0 + 60_000 }),
    /rolling 1h native.*small-vendor/,
  );

  // Rolling 1h ERC-20 tier cap on small-vendor: 900 + 700 = 1600 > 1500.
  assert.equal(
    reserveSpend(
      { sender: AA, callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 900n)) },
      '0x' + '23'.repeat(32),
      pol,
      true,
      { now: t0 + 120_000 },
    ),
    '',
  );
  assert.match(
    reserveSpend(
      { sender: AA, callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 700n)) },
      '0x' + '24'.repeat(32),
      pol,
      true,
      { now: t0 + 180_000 },
    ),
    /rolling 1h token.*small-vendor/,
  );
});

test('Policy v2 portfolio-% caps and gas_limits (fail-closed without snapshot, exact bps & USD checks)', (t) => {
  withTempHome(t);
  const pol = writePolicy({
    version: 2,
    max_native_wei: '1000000000000000000',
    allow_recipients: [DEST_A, USDC],
    max_erc20: { [USDC.toLowerCase()]: '1000000000' },
    portfolio_caps: {
      max_pct_per_op: 10,
      max_pct_window: { '24h': 15 },
      fail_closed: true,
    },
    gas_limits: {
      max_fee_per_gas_wei: '50000000000',
      max_priority_fee_per_gas_wei: '2000000000',
      max_prefund_wei: '5000000000000000',
    },
  });

  const op = {
    sender: AA,
    callData: encodeExecute(DEST_A, 100n, '0x'),
    maxFeePerGas: 10_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  };

  // Fail-closed when snapshot missing.
  assert.match(policyCheck(op, pol), /requires a balance snapshot/);

  // 100 / 1000 = 10% -> allowed.
  const snap = { nativeWei: 1000n };
  assert.equal(policyCheck(op, pol, { balanceSnapshot: snap }), '');

  // 101 / 1000 = 10.1% -> rejected.
  const overOp = { ...op, callData: encodeExecute(DEST_A, 101n, '0x') };
  assert.match(policyCheck(overOp, pol, { balanceSnapshot: snap }), /exceeds 10% of balance/);

  // Rolling 24h portfolio cap (15%): 100 + 60 = 160 / 1000 = 16% -> rejected.
  const t0 = 1_700_000_000_000;
  assert.equal(
    reserveSpend(op, '0x' + '31'.repeat(32), pol, true, { now: t0, balanceSnapshot: snap }),
    '',
  );
  const op60 = { ...op, callData: encodeExecute(DEST_A, 60n, '0x') };
  assert.match(
    reserveSpend(op60, '0x' + '32'.repeat(32), pol, true, { now: t0 + 1000, balanceSnapshot: snap }),
    /exceeds 15% of balance/,
  );

  // USD valuation snapshot: $50 out of $1000 total = 5% (allowed); $120 out of $1000 = 12% (denied).
  const usdSnap = {
    nativeWei: 1000n,
    tokens: { [USDC.toLowerCase()]: 500_000_000n },
    usd: { totalUsd: 1000, nativeUsd: 500, tokensUsd: { [USDC.toLowerCase()]: 500 } },
  };
  assert.equal(policyCheck(op, pol, { balanceSnapshot: usdSnap }), '');
  const usdOverOp = { ...op, callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 120_000_000n)) };
  assert.match(policyCheck(usdOverOp, pol, { balanceSnapshot: usdSnap }), /exceeds 10% portfolio cap/);

  // Gas limits check.
  assert.match(
    policyCheck({ ...op, maxFeePerGas: 60_000_000_000n }, pol, { balanceSnapshot: snap }),
    /maxFeePerGas/,
  );
  assert.match(
    policyCheck({ ...op, maxPriorityFeePerGas: 3_000_000_000n }, pol, { balanceSnapshot: snap }),
    /maxPriorityFeePerGas/,
  );
});

test('Policy v2 -> SessionKeyValidator Merkle compiler, sessionCovers, and multi-leaf proof selection', async (t) => {
  withTempHome(t);
  writeKeystore(OWNER_KEY, 'p1b-pass');

  const pol = writePolicy({
    version: 2,
    max_native_wei: '1000000000000000',
    allow_recipients: [DEST_A, DEST_B, USDC],
    max_erc20: { [USDC.toLowerCase()]: '2000000' },
    windows: { '24h': { max_native_wei: '1000000000000000' } },
    rate_limits: {
      per_session: { interval_seconds: 86400, max_ops: 7 },
    },
    recipient_tiers: [
      {
        name: 'capped-a',
        addresses: [DEST_A],
        max_erc20_per_op: { [USDC.toLowerCase()]: '1000000' },
      },
    ],
  });

  const compiled = compilePolicyToSessionPerms(pol, { validAfter: 1700000000 });
  assert.equal(compiled.permissions.length, 2, 'one leaf for DEST_A and one for DEST_B');
  assert.ok(compiled.warnings.some((w) => /Rolling spend windows/.test(w)));

  const leafA = compiled.permissions.find((p) => p.rules[0].param.endsWith(DEST_A.slice(2).toLowerCase()));
  const leafB = compiled.permissions.find((p) => p.rules[0].param.endsWith(DEST_B.slice(2).toLowerCase()));
  assert.ok(leafA && leafB);
  assert.equal(BigInt(leafA.rules[1].param), 1_000_000n, 'tier cap tightens on-chain ParamRule for DEST_A');
  assert.equal(BigInt(leafB.rules[1].param), 2_000_000n, 'base max_erc20 applies to DEST_B');
  assert.deepEqual(leafA.executionRule, { validAfter: 1700000000, interval: 86400, runs: 7 });

  // Verify exact SessionLeaf.t.sol golden hash when index=2 for DEST_A (1_000_000, validAfter=1700000000, interval=86400, runs=7)!
  assert.equal(
    permissionLeaf({ ...leafA, index: 2 }),
    '0x3c90a59ffdad53be02084aa9c71eaf6a51fcba6f6b4fa1a83bd474a7927978e8',
    'compiled leaf matches SessionLeaf.t.sol test_leafWithParamRulesAndExecutionRule bit-for-bit',
  );

  // Create a session directly from policy.json and verify sessionCovers enforces ParamRule[]!
  const created = sessionCreate({ fromPolicy: true, validAfter: 1700000000 });
  assert.equal(created.permissionsCount, 2);
  sessionUnlock(created.address);
  const sess = unlockedSession();
  assert.equal(sess.permissions.length, 2);

  const okA = { sender: AA, callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 1_000_000n)) };
  const overA = { sender: AA, callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, 1_000_001n)) };
  const okB = { sender: AA, callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_B, 1_500_000n)) };
  const badRecip = { sender: AA, callData: encodeExecute(USDC, 0n, encodeTransfer(ATTACKER, 1n)) };

  assert.equal(sessionCovers(okA, sess), '');
  assert.match(sessionCovers(overA, sess), /no compiled permission matches/);
  assert.equal(sessionCovers(okB, sess), '');
  assert.match(sessionCovers(badRecip, sess), /no compiled permission matches/);

  // Verify signUserOp picks the exact matching leaf (leafB for DEST_B) in its packed proof!
  const rpcSrv = createHttpServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (!body.trim()) {
        res.writeHead(400);
        res.end();
        return;
      }
      const m = JSON.parse(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: m.method === 'eth_chainId' ? '0x1' : '0x0' }));
    });
  });
  await new Promise((r) => rpcSrv.listen(0, '127.0.0.1', r));
  t.after(() => rpcSrv.close());

  setRpcUrl(`http://127.0.0.1:${rpcSrv.address().port}`, []);

  const signedB = await signUserOp(
    {
      ...okB,
      nonce: 0n,
      initCode: '0x',
      callGasLimit: 100000n,
      verificationGasLimit: 150000n,
      preVerificationGas: 50000n,
      maxFeePerGas: 1_000_000_000n,
      maxPriorityFeePerGas: 1_000_000_000n,
      paymasterAndData: '0x',
      signature: '0x',
    },
    { signer: 'session', chainId: 1 },
  );
  const tree = sessionMerkle(sess);
  const idxB = tree.perms.findIndex((p) => p.rules[0].param.endsWith(DEST_B.slice(2).toLowerCase()));
  const expectedProofTail = encodePermissionProof(tree.perms[idxB], tree.proofs[idxB]).slice(2);
  assert.ok(signedB.op.signature.endsWith(expectedProofTail), 'signature carries exact Merkle proof for DEST_B leaf');
});

test('End-to-end signerd with signed Policy v2, rate limits, and compiled session key', async (t) => {
  const dir = withTempHome(t);
  writeKeystore(OWNER_KEY, 'p1b-pass');

  const v2Doc = {
    version: 2,
    max_native_wei: '10000000000000000',
    allow_recipients: [DEST_A, USDC],
    max_erc20: { [USDC.toLowerCase()]: '5000000' },
    rate_limits: { max_ops_per_hour: 1 },
    contracts: {
      [USDC.toLowerCase()]: {
        selectors: {
          '0xa9059cbb': {
            max_value_wei: '0',
            args: [
              { offset: 0, type: 'address', op: 'eq', value: DEST_A },
              { offset: 32, type: 'uint256', op: 'lte', value: '1000000' },
            ],
            execution_rule: { valid_after: 0, interval: 3600, runs: 5 },
          },
        },
      },
    },
  };
  writeFileSync(process.env.BLACKSMITH_POLICY, JSON.stringify(v2Doc, null, 2), { mode: 0o600 });
  withPasswordFile((pw) => signPolicyFile({ passwordFile: pw }));

  const rpcSrv = createHttpServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (!body.trim()) {
        res.writeHead(400);
        res.end();
        return;
      }
      const m = JSON.parse(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: m.method === 'eth_chainId' ? '0x1' : '0x0' }));
    });
  });
  await new Promise((r) => rpcSrv.listen(0, '127.0.0.1', r));
  const rpcUrl = `http://127.0.0.1:${rpcSrv.address().port}`;
  const sockPath = join(dir, 'signerd.sock');
  const daemon = await startSignerd({ socketPath: sockPath, requireSignedPolicy: true });
  t.after(async () => {
    await daemon.close();
    rpcSrv.close();
  });

  const created = await signerdCall('session.create', { from_policy: true }, { socketPath: sockPath });
  assert.equal(created.permissionsCount, 1);
  await signerdCall('session.unlock', { session: created.address }, { socketPath: sockPath });

  const makeOp = (nonce, amt) => ({
    sender: AA,
    nonce,
    initCode: '0x',
    callData: encodeExecute(USDC, 0n, encodeTransfer(DEST_A, amt)),
    callGasLimit: 0n,
    verificationGasLimit: 0n,
    preVerificationGas: 0n,
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
    paymasterAndData: '0x',
    signature: '0x',
  });

  // Over arg constraint (1_000_001 > 1_000_000) is rejected.
  await assert.rejects(
    () => signerdCall('userop.sign', { userOp: makeOp(1n, 1_000_001n), chain: 1, rpc: rpcUrl, signer: 'session' }, { socketPath: sockPath }),
    /exceeds max 1000000/,
  );

  // Valid op 1 succeeds and writes hold to spend.jsonl.
  const r1 = await signerdCall('userop.sign', { userOp: makeOp(1n, 500_000n), chain: 1, rpc: rpcUrl, signer: 'session' }, { socketPath: sockPath });
  assert.equal(r1.signer, 'session');
  assert.equal(existsSync(join(dir, 'spend.jsonl')), true);

  // Second op in same hour hits rate_limits.max_ops_per_hour = 1.
  await assert.rejects(
    () => signerdCall('userop.sign', { userOp: makeOp(2n, 500_000n), chain: 1, rpc: rpcUrl, signer: 'session' }, { socketPath: sockPath }),
    /rate limit exceeded \(global: 1\/1 ops in 1h\)/,
  );
});
