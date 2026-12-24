import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ENTRY_POINT,
  USER_OP_TOPIC,
  encodeExecute,
  encodeExecuteBatch,
  encodeTransfer,
  hashUserOp,
  requiredPrefund,
} from '../../onchain-ui/kernel.mjs';
import { parsePolicyDocument } from '../policy-schema.mjs';
import {
  PLAN_STATUSES,
  STEP_STATUSES,
  createPlan,
  evaluatePrecondition,
  getPlan,
  listPlans,
  preflightPlanPolicy,
  runPlan,
  validateAndSortDag,
} from '../plan-dag.mjs';
import {
  buildWysiwysSummary,
  summaryHashesEqual,
  verifyWysiwysSummary,
} from '../wysiwys.mjs';
import {
  approvalDigest,
  approvalRecordPath,
  approveRequest,
  consumeApprovalForSign,
  enqueueApproval,
  getApproval,
  verifyApprovalWysiwys,
} from '../approvals.mjs';
import { runCli as runApproveCli } from '../approve-cli.mjs';
import { readAuditLog } from '../audit.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { callTool } from '../tools.mjs';
import { purgeAllSignedSessions } from '../aa-sign.mjs';
import { sessionLock } from '../session.mjs';
import { createPrng, deriveSeed, resolvePbtConfig } from './pbt.mjs';

const SENDER = '0x1111111111111111111111111111111111111111';
const RECIP_A = '0x2222222222222222222222222222222222222222';
const RECIP_B = '0x3333333333333333333333333333333333333333';
const ROGUE = '0x9999999999999999999999999999999999999999';
const TOKEN = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const SPENDER = '0x4444444444444444444444444444444444444444';
const OWNER = '0x5555555555555555555555555555555555555555';
const TX_OK = '0x' + 'aa'.repeat(32);
const TX_FAIL = '0x' + 'bb'.repeat(32);

function withTempHome(t, extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p9-'));
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  const prevSock = process.env.BLACKSMITH_SIGNERD_SOCK;
  const passFile = join(dir, 'pass.txt');
  writeFileSync(passFile, 'test-passphrase-phase9\n', { mode: 0o600 });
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
    callData: encodeExecute(RECIP_A, 100_000_000_000_000_000n, '0x'), // 0.1 ETH
    callGasLimit: 100_000n,
    verificationGasLimit: 150_000n,
    preVerificationGas: 50_000n,
    maxFeePerGas: 10_000_000_000n, // 10 gwei -> prefund = 0.003 ETH
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: '0x',
    ...overrides,
  };
}

function makePolicy(overrides = {}) {
  return parsePolicyDocument({
    version: 2,
    max_native_wei: '1000000000000000000', // 1 ETH
    max_erc20: { [TOKEN]: '1000000' },
    allow_recipients: [RECIP_A, RECIP_B, TOKEN, SPENDER],
    ...overrides,
  });
}

function padU256(n) {
  return '0x' + BigInt(n).toString(16).padStart(64, '0');
}

function startMockRpcServer(t, handlers = {}) {
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const msg = JSON.parse(body);
      const reply = (result, error) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify(
            error ? { jsonrpc: '2.0', id: msg.id, error } : { jsonrpc: '2.0', id: msg.id, result },
          ),
        );
      };
      if (handlers[msg.method]) {
        try {
          const out = handlers[msg.method](msg.params || []);
          if (out && out.__rpcError) reply(null, out.__rpcError);
          else reply(out);
        } catch (e) {
          reply(null, { code: -32000, message: e.message });
        }
        return;
      }
      if (msg.method === 'eth_chainId') return reply('0x1');
      if (msg.method === 'eth_getBalance') return reply(padU256(5_000_000_000_000_000_000n));
      if (msg.method === 'eth_getCode') return reply('0x');
      if (msg.method === 'eth_getLogs') return reply([{ address: TOKEN, topics: [], data: '0x' }]);
      if (msg.method === 'eth_blockNumber') return reply('0x100');
      if (msg.method === 'eth_simulateV1' || msg.method === 'debug_traceCall') {
        return reply(null, { code: -32601, message: 'Method not found' });
      }
      reply('0x0');
    });
  });
  return new Promise((resolveListen) => {
    server.listen(0, '127.0.0.1', () => {
      t.after(() => new Promise((r) => server.close(r)));
      resolveListen(`http://127.0.0.1:${server.address().port}`);
    });
  });
}

// ============================================================================
// 1. DAG Validation & Cycle Rejection
// ============================================================================

test('DAG validation: deterministic topological sort for diamond DAG and cycle rejection', () => {
  const diamond = validateAndSortDag([
    { step_id: 'step_d', depends_on: ['step_b', 'step_c'] },
    { step_id: 'step_b', depends_on: ['step_a'] },
    { step_id: 'step_c', depends_on: ['step_a'] },
    { step_id: 'step_a', depends_on: [] },
  ]);
  assert.deepEqual(diamond.order, ['step_a', 'step_b', 'step_c', 'step_d']);

  // Self-cycle
  assert.throws(
    () => validateAndSortDag([{ step_id: 'a', depends_on: ['a'] }]),
    /DAG cycle detected.*depends on itself/i,
  );

  // 2-node cycle
  assert.throws(
    () =>
      validateAndSortDag([
        { step_id: 'a', depends_on: ['b'] },
        { step_id: 'b', depends_on: ['a'] },
      ]),
    /DAG cycle detected/i,
  );

  // 3-node cycle
  assert.throws(
    () =>
      validateAndSortDag([
        { step_id: 's1', depends_on: ['s3'] },
        { step_id: 's2', depends_on: ['s1'] },
        { step_id: 's3', depends_on: ['s2'] },
      ]),
    /DAG cycle detected/i,
  );

  // Unknown dependency
  assert.throws(
    () => validateAndSortDag([{ step_id: 's1', depends_on: ['missing'] }]),
    /unknown step "missing"/i,
  );

  // Duplicate step_id
  assert.throws(
    () =>
      validateAndSortDag([
        { step_id: 'dup', depends_on: [] },
        { step_id: 'dup', depends_on: [] },
      ]),
    /duplicate step_id/i,
  );
});

// ============================================================================
// 2. Aggregate Policy Pre-Flight Across Entire DAG
// ============================================================================

test('DAG aggregate policy pre-flight rejects cumulative spend and gas violations before step 1', (t) => {
  const { dir } = withTempHome(t);
  const pol = makePolicy({
    max_native_wei: '1000000000000000000', // 1 ETH cap
    max_erc20: { [TOKEN]: '1000' },
    gas_limits: {
      max_gas_wei_window: { '1h': '7000000000000000' }, // 0.007 ETH total gas (each op prefund is 0.003 ETH)
    },
    rate_limits: {
      max_ops_per_hour: 2,
    },
  });

  // Case A: 3 steps each 0.4 ETH (each < 1 ETH individually, sum 1.2 ETH + prefunds > 1 ETH).
  assert.throws(
    () =>
      createPlan(
        {
          chain: 1,
          steps: [
            { step_id: 's1', user_op: makeOp({ nonce: 0n, callData: encodeExecute(RECIP_A, 400_000_000_000_000_000n, '0x') }) },
            { step_id: 's2', depends_on: ['s1'], user_op: makeOp({ nonce: 1n, callData: encodeExecute(RECIP_A, 400_000_000_000_000_000n, '0x') }) },
            { step_id: 's3', depends_on: ['s2'], user_op: makeOp({ nonce: 2n, callData: encodeExecute(RECIP_A, 400_000_000_000_000_000n, '0x') }) },
          ],
        },
        { policy: pol, homeDir: dir },
      ),
    /aggregate DAG native\+deposit\+prefund.*exceeds max_native_wei/i,
  );

  // Case B: 2 ERC-20 steps each 600 units (each < 1000 individually, sum 1200 > 1000).
  assert.throws(
    () =>
      createPlan(
        {
          chain: 1,
          steps: [
            { step_id: 't1', user_op: makeOp({ nonce: 0n, callData: encodeExecute(TOKEN, 0n, encodeTransfer(RECIP_A, 600n)) }) },
            { step_id: 't2', depends_on: ['t1'], user_op: makeOp({ nonce: 1n, callData: encodeExecute(TOKEN, 0n, encodeTransfer(RECIP_B, 600n)) }) },
          ],
        },
        { policy: pol, homeDir: dir },
      ),
    /aggregate DAG token.*exceeds max_erc20/i,
  );

  // Case C: 3 tiny steps exceed cumulative 1h gas window (3 * 0.003 = 0.009 ETH > 0.007 ETH).
  const polGasOnly = makePolicy({
    max_native_wei: '1000000000000000000',
    gas_limits: { max_gas_wei_window: { '1h': '7000000000000000' } },
  });
  assert.throws(
    () =>
      createPlan(
        {
          chain: 1,
          steps: [
            { step_id: 'g1', user_op: makeOp({ nonce: 0n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
            { step_id: 'g2', depends_on: ['g1'], user_op: makeOp({ nonce: 1n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
            { step_id: 'g3', depends_on: ['g2'], user_op: makeOp({ nonce: 2n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
          ],
        },
        { policy: polGasOnly, homeDir: dir },
      ),
    /aggregate DAG cumulative gas.*exceeds 1h/i,
  );

  // Case D: Step 2 targets non-allowlisted recipient -> rejected before step 1 executes.
  assert.throws(
    () =>
      createPlan(
        {
          chain: 1,
          steps: [
            { step_id: 'ok1', user_op: makeOp({ nonce: 0n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
            { step_id: 'bad2', depends_on: ['ok1'], user_op: makeOp({ nonce: 1n, callData: encodeExecute(ROGUE, 1n, '0x') }) },
          ],
        },
        { policy: makePolicy(), homeDir: dir },
      ),
    /Step "bad2" denied by policy/i,
  );

  // Case E: 3 steps exceed global rate limit of 2 ops/hour.
  const polRate = makePolicy({
    rate_limits: { max_ops_per_hour: 2 },
  });
  assert.throws(
    () =>
      createPlan(
        {
          chain: 1,
          steps: [
            { step_id: 'r1', user_op: makeOp({ nonce: 0n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
            { step_id: 'r2', depends_on: ['r1'], user_op: makeOp({ nonce: 1n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
            { step_id: 'r3', depends_on: ['r2'], user_op: makeOp({ nonce: 2n, callData: encodeExecute(RECIP_A, 1n, '0x') }) },
          ],
        },
        { policy: polRate, homeDir: dir },
      ),
    /exceeds global.*rate limit/i,
  );
});

// ============================================================================
// 3. Per-Step Preconditions & Abort-on-Failure / Rollback / Resumability
// ============================================================================

test('DAG preconditions (balance_floor, allowance_check, prior_tx_receipt, block_deadline) & abort-on-failure', async (t) => {
  const { dir } = withTempHome(t);
  const pol = makePolicy();

  // Direct precondition unit checks
  const mockJrpc = async (_url, method, params) => {
    if (method === 'eth_getBalance') return padU256(500n);
    if (method === 'eth_call') {
      const data = String(params[0].data || '');
      if (data.startsWith('0x70a08231')) return padU256(250n); // balanceOf
      if (data.startsWith('0xdd62ed3e')) return padU256(100n); // allowance
    }
    if (method === 'eth_getTransactionReceipt') {
      return params[0] === TX_OK ? { status: '0x1' } : { status: '0x0' };
    }
    if (method === 'eth_getBlockByNumber') {
      return { number: '0x64', timestamp: '0x3e8' }; // block 100, ts 1000
    }
    return '0x0';
  };

  assert.equal((await evaluatePrecondition({ kind: 'balance_floor', account: SENDER, token: 'eth', min_amount: '500' }, { jrpcFn: mockJrpc })).ok, true);
  assert.equal((await evaluatePrecondition({ kind: 'balance_floor', account: SENDER, token: 'eth', min_amount: '501' }, { jrpcFn: mockJrpc })).ok, false);
  assert.equal((await evaluatePrecondition({ kind: 'balance_floor', account: SENDER, token: TOKEN, min_amount: '250' }, { jrpcFn: mockJrpc })).ok, true);
  assert.equal((await evaluatePrecondition({ kind: 'allowance_check', token: TOKEN, owner: SENDER, spender: SPENDER, min_amount: '100' }, { jrpcFn: mockJrpc })).ok, true);
  assert.equal((await evaluatePrecondition({ kind: 'allowance_check', token: TOKEN, owner: SENDER, spender: SPENDER, min_amount: '101' }, { jrpcFn: mockJrpc })).ok, false);
  assert.equal((await evaluatePrecondition({ kind: 'prior_tx_receipt', tx_hash: TX_OK, require_status: 1 }, { jrpcFn: mockJrpc })).ok, true);
  assert.equal((await evaluatePrecondition({ kind: 'prior_tx_receipt', tx_hash: TX_FAIL, require_status: 1 }, { jrpcFn: mockJrpc })).ok, false);
  assert.equal((await evaluatePrecondition({ kind: 'block_deadline', max_block: 100, max_timestamp: 1000 }, { jrpcFn: mockJrpc })).ok, true);
  assert.equal((await evaluatePrecondition({ kind: 'block_deadline', max_block: 99 }, { jrpcFn: mockJrpc })).ok, false);

  // Full 3-step DAG where step 2 fails balance_floor -> step 3 is aborted and onRollback fires.
  const plan = createPlan(
    {
      chain: 1,
      abort_on_failure: true,
      steps: [
        {
          step_id: 's1',
          user_op: makeOp({ nonce: 0n }),
          preconditions: [{ kind: 'block_deadline', max_block: 150 }],
        },
        {
          step_id: 's2',
          depends_on: ['s1'],
          user_op: makeOp({ nonce: 1n }),
          preconditions: [
            { kind: 'prior_tx_receipt', step_id: 's1', require_status: 1 },
            { kind: 'balance_floor', token: TOKEN, min_amount: '999' }, // will fail (250 < 999)
          ],
        },
        {
          step_id: 's3',
          depends_on: ['s2'],
          user_op: makeOp({ nonce: 2n }),
        },
      ],
    },
    { policy: pol, homeDir: dir },
  );

  const executed = [];
  let rollbackInfo = null;
  const runRes = await runPlan(plan.plan_id, {
    live: true,
    policy: pol,
    homeDir: dir,
    jrpcFn: mockJrpc,
    executeStep: async ({ step }) => {
      executed.push(step.step_id);
      return { status: 'completed', txHash: TX_OK };
    },
    onRollback: async (info) => {
      rollbackInfo = info;
      return { rolled_back_after: info.completedSteps.map((s) => s.step_id) };
    },
  });

  assert.equal(runRes.status, PLAN_STATUSES.ABORTED);
  assert.equal(runRes.failed_step, 's2');
  assert.match(runRes.error, /balance_floor failed/i);
  assert.deepEqual(executed, ['s1']);
  assert.ok(rollbackInfo);
  assert.deepEqual(rollbackInfo.completedSteps.map((s) => s.step_id), ['s1']);

  const persisted = getPlan(plan.plan_id, { homeDir: dir });
  assert.equal(persisted.status, PLAN_STATUSES.ABORTED);
  assert.equal(persisted.steps.find((s) => s.step_id === 's1').status, STEP_STATUSES.COMPLETED);
  assert.equal(persisted.steps.find((s) => s.step_id === 's2').status, STEP_STATUSES.FAILED);
  assert.equal(persisted.steps.find((s) => s.step_id === 's3').status, STEP_STATUSES.ABORTED);
  assert.deepEqual(persisted.rollback_report, { rolled_back_after: ['s1'] });

  const audits = readAuditLog({ event: 'PLAN_ABORTED', homeDir: dir });
  assert.equal(audits.length, 1);
  assert.equal(audits[0].details.failed_step, 's2');
});

test('DAG persistent resumable execution across HITL pause and resume', async (t) => {
  const { dir } = withTempHome(t);
  const pol = makePolicy();
  const plan = createPlan(
    {
      chain: 1,
      steps: [
        { step_id: 'step1', user_op: makeOp({ nonce: 0n }) },
        { step_id: 'step2', depends_on: ['step1'], user_op: makeOp({ nonce: 1n }) },
        { step_id: 'step3', depends_on: ['step2'], user_op: makeOp({ nonce: 2n }) },
      ],
    },
    { policy: pol, homeDir: dir },
  );

  const ran = [];
  let approvedStep2 = false;
  const execStep = async ({ step }) => {
    ran.push(step.step_id);
    if (step.step_id === 'step2' && !approvedStep2) {
      return { status: 'pending_approval', approval_id: 'apr_1234567890abcdef' };
    }
    return { status: 'completed', txHash: TX_OK };
  };

  const first = await runPlan(plan.plan_id, { policy: pol, homeDir: dir, live: true, executeStep: execStep });
  assert.equal(first.status, PLAN_STATUSES.PAUSED);
  assert.equal(first.waiting_step, 'step2');
  assert.deepEqual(ran, ['step1', 'step2']);

  // Simulate operator approval, then resume from disk.
  approvedStep2 = true;
  const resumed = await runPlan(plan.plan_id, { policy: pol, homeDir: dir, live: true, executeStep: execStep });
  assert.equal(resumed.status, PLAN_STATUSES.COMPLETED);
  // step1 was already completed and must NOT be re-executed.
  assert.deepEqual(ran, ['step1', 'step2', 'step2', 'step3']);
  assert.equal(listPlans({ status: 'completed', homeDir: dir }).length, 1);
});

// ============================================================================
// 4. Tamper-Proof WYSIWYS Intent Summaries & Approval Binding
// ============================================================================

test('WYSIWYS summary is deterministic and fails closed on any field tamper', () => {
  const op = makeOp({
    callData: encodeExecuteBatch([
      { to: RECIP_A, value: 50_000_000_000_000_000n, data: '0x' },
      { to: TOKEN, value: 0n, data: encodeTransfer(RECIP_B, 250_000n) },
    ]),
  });
  const sim = {
    supported: true,
    method: 'eth_simulateV1',
    diff: {
      stateDiffHash: '0x' + '11'.repeat(32),
      kernelNativeOut: 50_000_000_000_000_000n,
      kernelNativeIn: 0n,
      kernelErc20Out: { [TOKEN]: 250_000n },
      kernelErc20In: {},
      approvals: [],
      recipients: {
        [RECIP_A]: { native: 50_000_000_000_000_000n, deposit: 0n, erc20: {} },
        [RECIP_B]: { native: 0n, deposit: 0n, erc20: { [TOKEN]: 250_000n } },
      },
    },
  };
  const planGraph = {
    plan_id: 'plan_abcdef0123456789',
    plan_hash: '0x' + '22'.repeat(32),
    step_id: 'swap_leg',
    step_index: 1,
    total_steps: 2,
    depends_on: ['approve_leg'],
    preconditions_count: 1,
    aggregate_native_wei: '53000000000000000',
    aggregate_gas_wei: '3000000000000000',
    aggregate_erc20: { [TOKEN]: '250000' },
  };

  const w1 = buildWysiwysSummary({ userOp: op, chainId: 8453, simulationDiff: sim, planGraph });
  const w2 = buildWysiwysSummary({ userOp: op, chainId: 8453, simulationDiff: sim, planGraph });
  assert.match(w1.summaryHash, /^0x[0-9a-f]{64}$/);
  assert.equal(w1.summaryHash, w2.summaryHash);
  assert.equal(summaryHashesEqual(w1.summaryHash, w2.summaryHash), true);
  assert.match(w1.summaryText, /Base \(8453\)/);
  assert.match(w1.summaryText, /ERC-20 transfer 250000 base units/);
  assert.match(w1.summaryText, /DAG Plan: plan_abcdef0123456789/);

  // Exact verification passes
  assert.equal(
    verifyWysiwysSummary(w1.summaryHash, { userOp: op, chainId: 8453, simulationDiff: sim, planGraph }).ok,
    true,
  );

  // Tamper recipient in calldata -> fails closed
  const tamperedOp = {
    ...op,
    callData: encodeExecuteBatch([
      { to: ROGUE, value: 50_000_000_000_000_000n, data: '0x' },
      { to: TOKEN, value: 0n, data: encodeTransfer(RECIP_B, 250_000n) },
    ]),
  };
  const check = verifyWysiwysSummary(w1.summaryHash, { userOp: tamperedOp, chainId: 8453, simulationDiff: sim, planGraph });
  assert.equal(check.ok, false);
  assert.match(check.error, /WYSIWYS_TAMPER/);

  // Tamper gas bound -> fails closed
  const tamperedGas = { ...op, maxFeePerGas: op.maxFeePerGas + 1n };
  assert.equal(
    verifyWysiwysSummary(w1.summaryHash, { userOp: tamperedGas, chainId: 8453, simulationDiff: sim, planGraph }).ok,
    false,
  );
});

test('Approval ticket binds wysiwys_summary_hash into approvalDigest and rejects on-disk tampering', async (t) => {
  const { dir } = withTempHome(t);
  const op = makeOp();
  const uoh = hashUserOp(op, 1);

  const { record } = enqueueApproval({
    userOpHash: uoh,
    chainId: 1,
    op,
    triggers: ['manual_review'],
    homeDir: dir,
  });
  assert.match(record.wysiwys_summary_hash, /^0x[0-9a-f]{64}$/);
  assert.ok(record.wysiwys_summary.includes(RECIP_A));

  // approve-cli inspect displays summaryHash & wysiwys_summary
  let out = '';
  const code = await runApproveCli(['inspect', record.approval_id, '--local'], {
    stdout: { write: (s) => (out += s) },
    stderr: { write: () => {} },
  });
  assert.equal(code, 0);
  assert.match(out, new RegExp(record.wysiwys_summary_hash));
  assert.match(out, /wysiwys_summary:/);

  // Approving with wrong expectedSummaryHash fails closed
  await assert.rejects(
    () =>
      approveRequest(record.approval_id, {
        expectedSummaryHash: '0x' + 'ff'.repeat(32),
        cosigner: async () => ({ signer: OWNER, verified: true, method: 'test-cosigner' }),
        homeDir: dir,
      }),
    /WYSIWYS_TAMPER/,
  );

  // Approving with exact summaryHash succeeds
  const approved = await approveRequest(record.approval_id, {
    expectedSummaryHash: record.wysiwys_summary_hash,
    cosigner: async () => ({ signer: OWNER, verified: true, method: 'test-cosigner' }),
    homeDir: dir,
  });
  assert.equal(approved.status, 'approved');
  assert.equal(approved.decision.digest, approvalDigest(approved));

  // Tamper with wysiwys_summary_hash on disk after operator signed -> verifyApprovalWysiwys & consumeApprovalForSign fail closed!
  const p = approvalRecordPath(record.approval_id, dir);
  const onDisk = JSON.parse(readFileSync(p, 'utf8'));
  onDisk.wysiwys_summary_hash = '0x' + 'de'.repeat(32);
  writeFileSync(p, JSON.stringify(onDisk, null, 2) + '\n', { mode: 0o600 });

  assert.throws(
    () => verifyApprovalWysiwys(getApproval(record.approval_id, { homeDir: dir }), { op, chainId: 1 }),
    /WYSIWYS_TAMPER.*digest mismatch/i,
  );
  assert.throws(
    () => consumeApprovalForSign(uoh, { op, chainId: 1, homeDir: dir }),
    /WYSIWYS_TAMPER/i,
  );
});

// ============================================================================
// 5. End-to-End signerd WYSIWYS Tamper Rejection + DAG IPC + explain_userop
// ============================================================================

test('signerd verifies WYSIWYS summaryHash before signing and serves DAG plan IPC', async (t) => {
  const { dir } = withTempHome(t);
  const rpcUrl = await startMockRpcServer(t);

  // Write unsigned policy for signerd test (explicit requireSignedPolicy: false)
  const policyFile = join(dir, 'policy.json');
  writeFileSync(
    policyFile,
    JSON.stringify(
      {
        version: 2,
        max_native_wei: '1000000000000000000',
        max_erc20: { [TOKEN]: '1000000' },
        allow_recipients: [RECIP_A, RECIP_B, TOKEN],
        require_approval_above: {
          native_wei: '50000000000000000', // 0.05 ETH triggers HITL approval
        },
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );

  const sock = join(dir, 'signerd.sock');
  const daemon = await startSignerd({
    socketPath: sock,
    requireSignedPolicy: false,
    cosigner: async () => ({ signer: OWNER, verified: true, method: 'mock-hw' }),
  });
  t.after(() => daemon.close());
  process.env.BLACKSMITH_SIGNERD_SOCK = sock;

  const op = makeOp();
  // 1. Daemon-computed canonical WYSIWYS summary
  const summary = await signerdCall('wysiwys.summarize', { userOp: op, chain: 1 });
  assert.match(summary.summaryHash, /^0x[0-9a-f]{64}$/);

  // 2. signerd rejects userop.sign if caller supplies a tampered summaryHash
  const badHash = '0x' + '99'.repeat(32);
  await assert.rejects(
    () =>
      signerdCall('userop.sign', {
        userOp: op,
        chain: 1,
        rpc: rpcUrl,
        expectedSummaryHash: badHash,
      }),
    /WYSIWYS_TAMPER/i,
  );
  const tamperAudits = readAuditLog({ event: 'WYSIWYS_TAMPER', homeDir: dir });
  assert.equal(tamperAudits.length, 1);

  // 3. Valid summaryHash enqueues HITL approval with bound summaryHash
  const pending = await signerdCall('userop.sign', {
    userOp: op,
    chain: 1,
    rpc: rpcUrl,
    expectedSummaryHash: summary.summaryHash,
  });
  assert.equal(pending.status, 'pending_approval');
  assert.equal(pending.summaryHash, summary.summaryHash);

  // 4. Approve via signerd rejects wrong summaryHash, accepts exact summaryHash
  await assert.rejects(
    () => signerdCall('approvals.approve', { id: pending.approval_id, expectedSummaryHash: badHash }),
    /WYSIWYS_TAMPER/i,
  );
  const approved = await signerdCall('approvals.approve', {
    id: pending.approval_id,
    expectedSummaryHash: summary.summaryHash,
  });
  assert.equal(approved.status, 'approved');

  // 5. Tamper approval record on disk after approval -> signerd userop.sign fails closed BEFORE signing!
  const aprPath = approvalRecordPath(pending.approval_id, dir);
  const mutated = JSON.parse(readFileSync(aprPath, 'utf8'));
  mutated.wysiwys_summary_hash = badHash;
  writeFileSync(aprPath, JSON.stringify(mutated, null, 2) + '\n', { mode: 0o600 });

  await assert.rejects(
    () => signerdCall('userop.sign', { userOp: op, chain: 1, rpc: rpcUrl }),
    /WYSIWYS_TAMPER/i,
  );

  // 6. DAG IPC: plan.create, plan.get, plan.list, plan.abort
  const created = await signerdCall('plan.create', {
    plan: {
      chain: 1,
      steps: [
        { step_id: 'a', user_op: makeOp({ nonce: 0n }) },
        { step_id: 'b', depends_on: ['a'], user_op: makeOp({ nonce: 1n }) },
      ],
    },
  });
  assert.match(created.plan_id, /^plan_[0-9a-f]{16}$/);
  assert.equal(created.steps.length, 2);
  assert.match(created.steps[0].wysiwys_summary_hash, /^0x[0-9a-f]{64}$/);

  const fetched = await signerdCall('plan.get', { plan_id: created.plan_id });
  assert.equal(fetched.plan_hash, created.plan_hash);

  const listed = await signerdCall('plan.list', {});
  assert.equal(listed.length, 1);

  const aborted = await signerdCall('plan.abort', { plan_id: created.plan_id, reason: 'operator stop' });
  assert.equal(aborted.status, PLAN_STATUSES.ABORTED);

  // 7. explain_userop includes WYSIWYS summaryHash
  const explained = await callTool('explain_userop', { userOp: op, chain: 1, rpc: rpcUrl });
  assert.match(explained, /WYSIWYS summaryHash: 0x[0-9a-f]{64}/);
});

// ============================================================================
// 6. Property-Based Tests (Deterministic Seeded PRNG)
// ============================================================================

test('PBT: DAG topological sort invariants and 100% cycle rejection', () => {
  const { seed, runs } = resolvePbtConfig();
  const rng = createPrng(deriveSeed(seed, 'phase9-dag-pbt'));

  for (let r = 0; r < runs; r++) {
    const n = rng.int(2, 12);
    const ids = Array.from({ length: n }, (_, i) => `s${i}`);
    // Build a random acyclic DAG (only edges i -> j where i < j).
    const steps = ids.map((id, i) => {
      const deps = [];
      for (let j = 0; j < i; j++) {
        if (rng.bool(0.35)) deps.push(ids[j]);
      }
      return { step_id: id, depends_on: deps };
    });
    // Shuffle declaration order to ensure sort does not rely on input order.
    const shuffled = [...steps];
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = rng.int(0, i);
      [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }

    const res = validateAndSortDag(shuffled);
    assert.equal(res.order.length, n);
    const pos = new Map(res.order.map((id, idx) => [id, idx]));
    for (const s of steps) {
      for (const d of s.depends_on) {
        assert.ok(pos.get(d) < pos.get(s.step_id), `Dependency ${d} must precede ${s.step_id}`);
      }
    }

    // Inject a cycle by making a root/earlier node depend on a strictly later node that reaches it.
    const a = rng.int(0, n - 2);
    const b = rng.int(a + 1, n - 1);
    const cyclic = steps.map((s) => ({ step_id: s.step_id, depends_on: [...s.depends_on] }));
    if (!cyclic[b].depends_on.includes(ids[a])) cyclic[b].depends_on.push(ids[a]);
    cyclic[a].depends_on.push(ids[b]);
    assert.throws(() => validateAndSortDag(cyclic), /DAG cycle detected/i);
  }
});

test('PBT: WYSIWYS summaryHash strictly changes on any single-field UserOp mutation', () => {
  const { seed, runs } = resolvePbtConfig();
  const rng = createPrng(deriveSeed(seed, 'phase9-wysiwys-pbt'));

  for (let r = 0; r < runs; r++) {
    const val = rng.bigint(1n, 10n ** 18n);
    const nonce = rng.bigint(0n, 1000n);
    const fee = rng.bigint(1_000_000_000n, 100_000_000_000n);
    const baseOp = makeOp({
      nonce,
      maxFeePerGas: fee,
      callData: encodeExecute(RECIP_A, val, '0x'),
    });
    const base = buildWysiwysSummary({ userOp: baseOp, chainId: 1 });

    // Pick a random mutation
    const mutKind = rng.int(0, 4);
    let mutatedOp;
    if (mutKind === 0) mutatedOp = { ...baseOp, callData: encodeExecute(RECIP_B, val, '0x') };
    else if (mutKind === 1) mutatedOp = { ...baseOp, callData: encodeExecute(RECIP_A, val + 1n, '0x') };
    else if (mutKind === 2) mutatedOp = { ...baseOp, nonce: nonce + 1n };
    else if (mutKind === 3) mutatedOp = { ...baseOp, maxFeePerGas: fee + 1n };
    else mutatedOp = { ...baseOp, callGasLimit: baseOp.callGasLimit + 1n };

    const check = verifyWysiwysSummary(base.summaryHash, { userOp: mutatedOp, chainId: 1 });
    assert.equal(check.ok, false, `Mutation kind ${mutKind} must fail WYSIWYS verification`);
  }
});

test('PBT: Aggregate DAG policy pre-flight enforces cumulative ceiling across random multi-step splits', (t) => {
  const { dir } = withTempHome(t);
  const { seed, runs } = resolvePbtConfig({ runs: 100 });
  const rng = createPrng(deriveSeed(seed, 'phase9-agg-pbt'));
  const cap = 1_000_000_000_000_000_000n; // 1 ETH
  const pol = makePolicy({ max_native_wei: cap.toString() });

  for (let r = 0; r < runs; r++) {
    const k = rng.int(2, 5);
    const steps = [];
    let totalNative = 0n;
    for (let i = 0; i < k; i++) {
      const val = rng.bigint(100_000_000_000_000_000n, 450_000_000_000_000_000n); // 0.1..0.45 ETH
      const op = makeOp({ nonce: BigInt(i), callData: encodeExecute(RECIP_A, val, '0x') });
      const prefund = requiredPrefund(op.callGasLimit, op.verificationGasLimit, op.preVerificationGas, op.maxFeePerGas);
      totalNative += val + prefund;
      steps.push({
        step_id: `s${i}`,
        depends_on: i > 0 ? [`s${i - 1}`] : [],
        user_op: op,
      });
    }
    const pre = preflightPlanPolicy(
      { chain_id: 1, sender: SENDER, expires_at: Date.now() + 60_000, order: steps.map((s) => s.step_id), steps },
      pol,
      { homeDir: dir },
    );
    if (totalNative > cap) {
      assert.equal(pre.ok, false, `Cumulative ${totalNative} > cap ${cap} must be denied`);
      assert.equal(pre.action, 'DENY');
    } else {
      assert.equal(pre.ok, true, `Cumulative ${totalNative} <= cap ${cap} must be allowed`);
    }
  }
});

test('plan previews never consume live steps or persist simulated failures', async (t) => {
  const { dir } = withTempHome(t);
  const opts = { policy: makePolicy(), homeDir: dir };
  const { plan_id } = createPlan({
    chain: 1,
    steps: [{ step_id: 'payment', user_op: makeOp() }],
  }, opts);
  const before = getPlan(plan_id, opts);
  const preview = await runPlan(plan_id, {
    ...opts, live: false,
    executeStep: async () => ({ status: 'completed', dry_run: true }),
  });
  assert.deepEqual(getPlan(plan_id, opts), before);
  assert.equal(preview.plan.dry_run, true);
  const failed = await runPlan(plan_id, {
    ...opts, live: false,
    executeStep: async () => { throw new Error('preview unavailable'); },
  });
  assert.equal(failed.status, PLAN_STATUSES.ABORTED);
  assert.deepEqual(getPlan(plan_id, opts), before);
  let executed = 0;
  const result = await runPlan(plan_id, {
    ...opts, live: true,
    executeStep: async () => {
      executed++;
      return { status: 'completed', txHash: TX_OK };
    },
  });
  assert.equal(executed, 1);
  assert.equal(result.plan.steps[0].tx_hash, TX_OK);
  assert.equal(getPlan(plan_id, opts).status, PLAN_STATUSES.COMPLETED);
});

test('resuming an independent approval does not retry a failed step', async (t) => {
  const { dir } = withTempHome(t);
  const opts = { policy: makePolicy(), homeDir: dir, live: true };
  const { plan_id } = createPlan({
    chain: 1, abort_on_failure: false,
    steps: ['first', 'second'].map(step_id => ({ step_id, user_op: makeOp() })),
  }, opts);
  const paused = await runPlan(plan_id, {
    ...opts, executeStep: async ({ step }) => {
      if (step.step_id === 'first') throw new Error('submission failed');
      return { status: 'pending_approval', approval_id: 'approval' };
    },
  });
  assert.equal(paused.status, PLAN_STATUSES.PAUSED);
  const calls = [];
  const resumed = await runPlan(plan_id, {
    ...opts, executeStep: async ({ step }) => {
      calls.push(step.step_id);
      return { status: 'completed', txHash: TX_OK };
    },
  });
  assert.deepEqual(calls, ['second']);
  assert.equal(resumed.status, PLAN_STATUSES.FAILED);
  assert.equal(resumed.failed_step, 'first');
  assert.equal(resumed.error, 'submission failed');
});

for (const success of [true, false]) {
  test(`plan waits for the matching operation event (success=${success}) without resubmitting`, async t => {
    const { dir } = withTempHome(t);
    let receipt = null;
    let sends = 0;
    const opts = {
      policy: makePolicy(), homeDir: dir, live: true,
      executeStep: async () => { sends++; return { status: 'submitted', txHash: TX_OK }; },
      jrpcFn: async () => receipt,
    };
    const plan = createPlan({ chain: 1, steps: [{ step_id: 'pay', user_op: makeOp() }] }, opts);
    const run = () => runPlan(plan.plan_id, opts);
    assert.equal((await run()).status, PLAN_STATUSES.PAUSED);
    assert.equal((await run()).status, PLAN_STATUSES.PAUSED);
    receipt = { transactionHash: TX_OK, status: '0x1', logs: [] };
    await assert.rejects(run, /matching UserOperationEvent/);
    receipt.logs.push({
      address: ENTRY_POINT, topics: [USER_OP_TOPIC, plan.steps[0].user_op_hash],
      data: '0x' + [0, Number(success), 12, 1].map(v => v.toString(16).padStart(64, '0')).join(''),
    });
    assert.equal((await run()).status, success ? PLAN_STATUSES.COMPLETED : PLAN_STATUSES.FAILED);
    assert.equal(sends, 1);
  });
}
