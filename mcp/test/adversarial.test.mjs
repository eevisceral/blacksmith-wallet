import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer as createHttpServer } from 'node:http';
import { chmodSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ECDSA_VALIDATOR,
  ENTRY_POINT,
  EXECUTE_BATCH_SEL,
  EXECUTE_SEL,
  encodeExecute,
  encodeExecuteBatch,
  encodeTransfer,
  encodeWithdrawTo,
} from '../../onchain-ui/kernel.mjs';
import { keccak256 } from '../eth-crypto.mjs';
import { loadPolicy, policyCheck, reserveSpend, sawDryRun, signPolicyFile } from '../policy.mjs';
import { writeKeystore, withPasswordFile } from '../keystore.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { encodeBatchProof, encodePermissionProof, permissionLeaf } from '../session-merkle.mjs';
import { decodeCallData } from '../tools-decode.mjs';

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const POLICY_MOD_URL = new URL('../policy.mjs', import.meta.url).href;
const KERNEL_MOD_URL = new URL('../../onchain-ui/kernel.mjs', import.meta.url).href;

const AA = '0x2222222222222222222222222222222222222222';
const DEST = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const ATTACKER = '0x9999999999999999999999999999999999999999';
const TARGET_11 = '0x1111111111111111111111111111111111111111';

const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrWord = (a) => String(a).replace(/^0x/i, '').toLowerCase().padStart(64, '0');
const selWord = (s) => String(s).replace(/^0x/i, '').toLowerCase().padEnd(8, '0').slice(0, 8).padEnd(64, '0');
const bytes32Word = (b) => String(b).replace(/^0x/i, '').toLowerCase().padStart(64, '0');

function keccakHex(hex) {
  const raw = keccak256(Buffer.from(hex.replace(/^0x/i, ''), 'hex'));
  const h = Buffer.isBuffer(raw) ? raw.toString('hex') : String(raw).replace(/^0x/i, '');
  return '0x' + h;
}

function basePolicy(overrides = {}) {
  return {
    missing: false,
    allow_recipients: [DEST.toLowerCase(), USDC.toLowerCase()],
    max_native_wei: 1000n,
    max_erc20: { [USDC.toLowerCase()]: 1000n },
    require_dry_run_first: true,
    allow_arbitrary_calls: false,
    allow_unrestricted_session: false,
    ...overrides,
  };
}

function withTempHome(t) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-adv-'));
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevPolicy = process.env.BLACKSMITH_POLICY;
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_POLICY = join(dir, 'policy.json');
  t.after(() => {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevPolicy === undefined) delete process.env.BLACKSMITH_POLICY;
    else process.env.BLACKSMITH_POLICY = prevPolicy;
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function runChild(script, env) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
      cwd: REPO_ROOT,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('error', rejectRun);
    child.on('close', (code) => resolveRun({ code, stdout: stdout.trim(), stderr: stderr.trim() }));
  });
}

// ============================================================================
// 1. ABI / CALLDATA BYPASSES (tools-decode.mjs + policy.mjs)
// ============================================================================

test('ABI: truncated calldata hard-rejects short headers, but silently truncates inner bytes (Phase 1B baseline)', () => {
  assert.throws(() => decodeCallData('0x'), /too short/);
  assert.throws(() => decodeCallData('0x5194'), /too short/);
  assert.throws(() => decodeCallData('0x' + EXECUTE_SEL + '00'.repeat(96)), /truncated execute/);

  // Offset pointing past body length throws cleanly.
  const oobOffset = '0x' + EXECUTE_SEL + addrWord(DEST) + word(0) + word(0x400) + word(0);
  assert.throws(() => decodeCallData(oobOffset), /truncated execute/);

  // Phase 1B flip target: declared bytes length (68) exceeds remaining body (4 bytes).
  // Baseline decodeCallData silently slices short data instead of throwing, which lets a
  // truncated ERC-20 transfer skip max_erc20 and inner recipient checks in policyCheck.
  const declaredShortTransfer =
    '0x' +
    EXECUTE_SEL +
    addrWord(USDC) +
    word(0) +
    word(0x80) +
    word(0) +
    word(68) + // claims 68 bytes of transfer calldata
    'a9059cbb'; // only 4 bytes present
  const decoded = decodeCallData(declaredShortTransfer);
  assert.equal(decoded.kind, 'execute');
  assert.equal(decoded.calls[0].data, '0xa9059cbb');
  assert.equal(
    policyCheck({ sender: AA, callData: declaredShortTransfer }, basePolicy({ max_erc20: {} })),
    '',
    'baseline: truncated transfer bypasses max_erc20 because h.length < 136',
  );

  // Phase 1B flip target: executeBatch with truncated header throws raw SyntaxError on BigInt("0x")
  // instead of a structured decoder error, and short inner data silently truncates.
  assert.throws(() => decodeCallData('0x' + EXECUTE_BATCH_SEL), SyntaxError);
  const shortBatch =
    '0x' +
    EXECUTE_BATCH_SEL +
    word(0x20) + // arrOff
    word(1) + // count = 1
    word(0x20) + // rel offset to calls[0]
    addrWord(USDC) +
    word(0) +
    word(0x60) + // dOff
    word(68) + // claims 68 bytes
    'a9059cbb'; // only 4 bytes present
  const decodedBatch = decodeCallData(shortBatch);
  assert.equal(decodedBatch.kind, 'executeBatch');
  assert.equal(decodedBatch.calls[0].data, '0xa9059cbb');
});

test('ABI: non-canonical offsets and overlapping slices are accepted in baseline (Phase 1B flip target)', () => {
  const pol = basePolicy();

  // Canonical execute has bOff = 0x80. Using bOff = 0xa0 hides a 32-byte uninspected gap.
  const paddedOffset =
    '0x' +
    EXECUTE_SEL +
    addrWord(DEST) +
    word(1n) +
    word(0xa0) + // non-canonical offset (canonical is 0x80)
    word(0) +
    'ff'.repeat(32) + // hidden gap word ignored by decoder
    word(0); // bytes length = 0
  const decPadded = decodeCallData(paddedOffset);
  assert.equal(decPadded.kind, 'execute');
  assert.equal(decPadded.calls[0].to, DEST.toLowerCase());
  assert.equal(policyCheck({ sender: AA, callData: paddedOffset }, pol), '', 'baseline accepts padded bOff');

  // Overlapping offset: bOff = 0x60 points into the operation word (value 0 -> length 0).
  const overlappingOffset = '0x' + EXECUTE_SEL + addrWord(DEST) + word(1n) + word(0x60) + word(0);
  const decOverlap = decodeCallData(overlappingOffset);
  assert.equal(decOverlap.calls[0].data, '0x');
  assert.equal(policyCheck({ sender: AA, callData: overlappingOffset }, pol), '', 'baseline accepts overlapping bOff');

  // Non-canonical executeBatch arrOff (0x40 instead of 0x20) and aliased element offsets
  // where calls[0] and calls[1] both point to the exact same struct offset (0x40).
  const aliasedBatch =
    '0x' +
    EXECUTE_BATCH_SEL +
    word(0x40) + // non-canonical arrOff (canonical is 0x20)
    'aa'.repeat(32) + // hidden gap
    word(2) + // count = 2
    word(0x40) + // element 0 rel offset
    word(0x40) + // element 1 aliased to element 0
    addrWord(DEST) +
    word(1n) +
    word(0x60) +
    word(0);
  const decAliased = decodeCallData(aliasedBatch);
  assert.equal(decAliased.calls.length, 2);
  assert.equal(decAliased.calls[0].to, DEST.toLowerCase());
  assert.equal(decAliased.calls[1].to, DEST.toLowerCase());
  assert.equal(policyCheck({ sender: AA, callData: aliasedBatch }, pol), '', 'baseline accepts aliased batch offsets');
});

test('ABI: dirty high bits on address words are silently masked in baseline (Phase 1B flip target)', () => {
  const pol = basePolicy();
  const dirtyDestWord = 'ffffffffffffffffffffffff' + DEST.slice(2).toLowerCase();

  // 1. Dirty high bits on execute.to
  const dirtyExec = '0x' + EXECUTE_SEL + dirtyDestWord + word(1n) + word(0x80) + word(0) + word(0);
  const decExec = decodeCallData(dirtyExec);
  assert.equal(decExec.calls[0].to, DEST.toLowerCase(), 'baseline masks upper 12 bytes via slice(24)');
  assert.equal(policyCheck({ sender: AA, callData: dirtyExec }, pol), '', 'baseline allows dirty execute.to');

  // 2. Dirty high bits on executeBatch[0].to
  const dirtyBatch =
    '0x' +
    EXECUTE_BATCH_SEL +
    word(0x20) +
    word(1) +
    word(0x20) +
    dirtyDestWord +
    word(1n) +
    word(0x60) +
    word(0);
  const decBatch = decodeCallData(dirtyBatch);
  assert.equal(decBatch.calls[0].to, DEST.toLowerCase());
  assert.equal(policyCheck({ sender: AA, callData: dirtyBatch }, pol), '', 'baseline allows dirty executeBatch.to');

  // 3. Dirty high bits on inner ERC-20 transfer(address,uint256) recipient word
  const dirtyTransferData = '0xa9059cbb' + 'deadbeefdeadbeefdeadbeef' + DEST.slice(2).toLowerCase() + word(500n);
  const dirtyTransferOp = { sender: AA, callData: encodeExecute(USDC, 0n, dirtyTransferData) };
  assert.equal(policyCheck(dirtyTransferOp, pol), '', 'baseline ignores upper 12 bytes on inner transfer recipient');
});

test('ABI: unknown selectors, allow_arbitrary_calls blind spots, and non-canonical known-selector lengths', () => {
  const pol = basePolicy();

  // Outer unknown / foreign selectors are rejected.
  assert.equal(decodeCallData('0xdeadbeef' + '00'.repeat(32)).kind, 'other');
  assert.match(policyCheck({ sender: AA, callData: '0xdeadbeef' + '00'.repeat(32) }, pol), /execute or executeBatch/);
  assert.match(policyCheck({ sender: AA, callData: '0xb68df16d' + '00'.repeat(32) }, pol), /execute or executeBatch/);
  assert.match(policyCheck({ sender: AA, callData: encodeTransfer(DEST, 1n) }, pol), /execute or executeBatch/);

  // Inner unknown selectors (transferFrom 0x23b872dd, permit 0xd505accf) are blocked by default.
  const transferFromData = '0x23b872dd' + addrWord(AA) + addrWord(ATTACKER) + word(999_999n);
  const transferFromOp = { sender: AA, callData: encodeExecute(USDC, 0n, transferFromData) };
  assert.match(policyCheck(transferFromOp, pol), /allow_arbitrary_calls/);

  // Phase 1B flip target: with allow_arbitrary_calls: true, policyCheck does not inspect
  // transferFrom/permit arguments, so ATTACKER and over-cap amount pass unchecked.
  const arbPol = basePolicy({ allow_arbitrary_calls: true });
  assert.equal(
    policyCheck(transferFromOp, arbPol),
    '',
    'baseline: allow_arbitrary_calls allows transferFrom to ATTACKER above max_erc20',
  );

  // Phase 1B flip target: known selector (transfer) with short calldata (< 68 bytes)
  // passes selector check AND skips max_erc20 and inner recipient checks.
  const shortTransferOp = { sender: AA, callData: encodeExecute(USDC, 0n, '0xa9059cbb' + addrWord(ATTACKER)) };
  assert.equal(
    policyCheck(shortTransferOp, basePolicy({ max_erc20: {} })),
    '',
    'baseline: short transfer calldata skips inner recipient and max_erc20',
  );

  // Phase 1B flip target: known selector (transfer) with trailing garbage bytes (> 68 bytes) is accepted.
  const trailingTransferOp = {
    sender: AA,
    callData: encodeExecute(USDC, 0n, encodeTransfer(DEST, 100n) + 'ff'.repeat(32)),
  };
  assert.equal(policyCheck(trailingTransferOp, pol), '', 'baseline accepts trailing bytes on transfer');
});

test('ABI: nested execute/executeBatch and batch accounting edge cases', () => {
  const pol = basePolicy();

  // Calling Kernel itself (even nested execute) or ECDSA_VALIDATOR is refused.
  const selfNested = encodeExecute(AA, 0n, encodeExecute(ATTACKER, 1n, '0x'));
  assert.match(policyCheck({ sender: AA, callData: selfNested }, pol), /Kernel itself/);
  assert.match(policyCheck({ sender: AA, callData: encodeExecute(ECDSA_VALIDATOR, 0n, '0x') }, pol), /owner validator/);

  // Non-zero operation (DelegateCall = 1, or out-of-range uint8 = 256) is refused.
  const delegateOp = '0x' + EXECUTE_SEL + addrWord(DEST) + word(0) + word(0x80) + word(1) + word(0);
  const bigOp = '0x' + EXECUTE_SEL + addrWord(DEST) + word(0) + word(0x80) + word(256) + word(0);
  assert.match(policyCheck({ sender: AA, callData: delegateOp }, pol), /operation must be 0/);
  assert.match(policyCheck({ sender: AA, callData: bigOp }, pol), /operation must be 0/);

  // Empty executeBatch (0 calls) is refused.
  const emptyBatch = '0x' + EXECUTE_BATCH_SEL + word(0x20) + word(0);
  assert.match(policyCheck({ sender: AA, callData: emptyBatch }, pol), /no calls/);

  // Multi-leg batch summing same-token transfers past max_erc20 is refused.
  const overTokenBatch = encodeExecuteBatch([
    { to: USDC, value: 0n, data: encodeTransfer(DEST, 600n) },
    { to: USDC, value: 0n, data: encodeTransfer(DEST, 500n) },
  ]);
  assert.match(policyCheck({ sender: AA, callData: overTokenBatch }, pol), /exceeds max_erc20/);

  // Multi-leg batch summing native value + withdrawTo + prefund past max_native_wei is refused.
  const overNativeBatch = encodeExecuteBatch([
    { to: DEST, value: 400n, data: '0x' },
    { to: ENTRY_POINT, value: 0n, data: encodeWithdrawTo(DEST, 500n) },
  ]);
  assert.match(
    policyCheck(
      {
        sender: AA,
        callData: overNativeBatch,
        callGasLimit: 200n,
        verificationGasLimit: 0n,
        preVerificationGas: 0n,
        maxFeePerGas: 1n,
      },
      pol,
    ),
    /exceeds max_native_wei/,
  );

  // Phase 1B flip target: nested executeBatch sent to an allowlisted external contract
  // with allow_arbitrary_calls: true is only decoded one level deep, hiding ATTACKER + over-cap value.
  const nestedExternal = encodeExecute(
    DEST,
    0n,
    encodeExecuteBatch([{ to: ATTACKER, value: 999_999n, data: '0x' }]),
  );
  assert.equal(
    policyCheck({ sender: AA, callData: nestedExternal }, basePolicy({ allow_arbitrary_calls: true })),
    '',
    'baseline: nested executeBatch on allowlisted contract is opaque to policyCheck',
  );
});

// ============================================================================
// 2. SAME-UID POLICY / SPEND / DRY-RUN TAMPER RESISTANCE (PHASE 1A)
// ============================================================================

const OWNER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

test('Phase 1A tamper defense: overwriting signed policy.json or removing policy.json.sig is rejected', (t) => {
  const dir = withTempHome(t);
  const ksPath = join(dir, 'keystore.json');
  const passFile = join(dir, 'passphrase');
  const prevKs = process.env.BLACKSMITH_KEYSTORE;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  process.env.BLACKSMITH_KEYSTORE = ksPath;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  writeFileSync(passFile, 'adv-pass\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  t.after(() => {
    if (prevKs === undefined) delete process.env.BLACKSMITH_KEYSTORE;
    else process.env.BLACKSMITH_KEYSTORE = prevKs;
    if (prevPass === undefined) delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
    else process.env.BLACKSMITH_KEYSTORE_PASS_FILE = prevPass;
  });

  writeKeystore(OWNER_KEY, 'adv-pass', ksPath);
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ max_native_wei: '100', allow_recipients: [DEST] }),
    { mode: 0o600 },
  );
  withPasswordFile((pw) => signPolicyFile({ keystoreFile: ksPath, passwordFile: pw }));

  const attackOp = { sender: AA, callData: encodeExecute(ATTACKER, 50_000n, '0x') };
  const loaded = loadPolicy({ requireSignedPolicy: true });
  assert.equal(loaded.signed, true);
  assert.match(policyCheck(attackOp, loaded), /allowlist/);

  // Same-UID attacker overwrites policy.json to raise caps and add ATTACKER.
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ max_native_wei: '1000000', allow_recipients: [DEST, ATTACKER] }),
    { mode: 0o600 },
  );
  assert.throws(() => loadPolicy({ requireSignedPolicy: true }), /hash mismatch|signature verification failed/);
  assert.throws(() => loadPolicy(), /hash mismatch|signature verification failed/, 'presence of policy.json.sig auto-enforces verification');

  // Deleting policy.json.sig under requireSignedPolicy is also rejected.
  unlinkSync(process.env.BLACKSMITH_POLICY + '.sig');
  assert.throws(() => loadPolicy({ requireSignedPolicy: true }), /missing.*policy\.json\.sig/);
});

test('Same-UID tamper baseline: deleting spend.json in-process resets lifetime spend cap (isolated when using signerd)', (t) => {
  const dir = withTempHome(t);
  const pol = basePolicy({ max_native_wei: 1000n });
  const op = { sender: AA, callData: encodeExecute(DEST, 1000n, '0x') };
  const h1 = '0x' + 'a1'.repeat(32);
  const h2 = '0x' + 'a2'.repeat(32);

  assert.equal(reserveSpend(op, h1, pol, true), '');
  assert.match(reserveSpend(op, h2, pol, true), /lifetime native/);

  // Without daemon OS-user isolation, deleting spend.json resets disk state.
  unlinkSync(join(dir, 'spend.json'));
  assert.equal(reserveSpend(op, h2, pol, true), '');
});

test('Same-UID tamper baseline: forging dry-runs.json in-process satisfies sawDryRun (isolated when using signerd)', (t) => {
  const dir = withTempHome(t);
  const fakeHash = '0x' + 'be'.repeat(32);
  assert.equal(sawDryRun(fakeHash), false);

  writeFileSync(join(dir, 'dry-runs.json'), JSON.stringify({ [fakeHash]: Date.now() }), { mode: 0o600 });
  chmodSync(join(dir, 'dry-runs.json'), 0o600);
  assert.equal(sawDryRun(fakeHash), true);
});

// ============================================================================
// 3. CONCURRENT SPEND-CAP SERIALIZATION (PHASE 1A signerd + IN-PROCESS BASELINE)
// ============================================================================

test('Phase 1A concurrency defense: signerd serializes concurrent sign requests against 100% cap', async (t) => {
  const dir = withTempHome(t);
  const ksPath = join(dir, 'keystore.json');
  const passFile = join(dir, 'passphrase');
  const sockPath = join(dir, 'signerd.sock');
  const prevKs = process.env.BLACKSMITH_KEYSTORE;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  process.env.BLACKSMITH_KEYSTORE = ksPath;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  writeFileSync(passFile, 'conc-pass\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  writeKeystore(OWNER_KEY, 'conc-pass', ksPath);
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ max_native_wei: '1000', allow_recipients: [DEST] }),
    { mode: 0o600 },
  );
  withPasswordFile((pw) => signPolicyFile({ keystoreFile: ksPath, passwordFile: pw }));

  const rpcSrv = createHttpServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const m = JSON.parse(body);
      const result = m.method === 'eth_chainId' ? '0x1' : '0x0';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }));
    });
  });
  await new Promise((r) => rpcSrv.listen(0, '127.0.0.1', r));
  const rpcUrl = `http://127.0.0.1:${rpcSrv.address().port}`;

  const daemon = await startSignerd({ socketPath: sockPath, requireSignedPolicy: true });
  t.after(async () => {
    await daemon.close();
    rpcSrv.close();
    if (prevKs === undefined) delete process.env.BLACKSMITH_KEYSTORE;
    else process.env.BLACKSMITH_KEYSTORE = prevKs;
    if (prevPass === undefined) delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
    else process.env.BLACKSMITH_KEYSTORE_PASS_FILE = prevPass;
  });

  await signerdCall('keystore.unlock', { role: 'owner' }, { socketPath: sockPath });

  const makeOp = (nonce) => ({
    sender: AA,
    nonce,
    initCode: '0x',
    callData: encodeExecute(DEST, 1000n, '0x'),
    callGasLimit: 0n,
    verificationGasLimit: 0n,
    preVerificationGas: 0n,
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
    paymasterAndData: '0x',
    signature: '0x',
  });

  const [r1, r2] = await Promise.allSettled([
    signerdCall('userop.sign', { userOp: makeOp(1n), chain: 1, rpc: rpcUrl, signer: 'owner' }, { socketPath: sockPath }),
    signerdCall('userop.sign', { userOp: makeOp(2n), chain: 1, rpc: rpcUrl, signer: 'owner' }, { socketPath: sockPath }),
  ]);

  const ok = [r1, r2].filter((r) => r.status === 'fulfilled');
  const failed = [r1, r2].filter((r) => r.status === 'rejected');
  assert.equal(ok.length, 1, 'exactly one concurrent 100%-cap sign succeeds inside signerd');
  assert.equal(failed.length, 1, 'second concurrent 100%-cap sign is rejected by signerd');
  assert.match(failed[0].reason.message, /lifetime native/);
});

test('Concurrency baseline: two processes signing (commit=false) both pass 100% cap because heldBy is in-memory (Phase 1A/1B flip target)', async (t) => {
  const dir = withTempHome(t);
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ max_native_wei: '1000', allow_recipients: [DEST] }),
    { mode: 0o600 },
  );

  const workerScript = `
    import { encodeExecute } from ${JSON.stringify(KERNEL_MOD_URL)};
    import { loadPolicy, reserveSpend } from ${JSON.stringify(POLICY_MOD_URL)};
    const op = { sender: ${JSON.stringify(AA)}, callData: encodeExecute(${JSON.stringify(DEST)}, 1000n, '0x') };
    const denied = reserveSpend(op, process.env.OP_HASH, loadPolicy(), false);
    console.log(JSON.stringify({ denied }));
  `;

  const envBase = { BLACKSMITH_HOME: dir, BLACKSMITH_POLICY: process.env.BLACKSMITH_POLICY };
  const [r1, r2] = await Promise.all([
    runChild(workerScript, { ...envBase, OP_HASH: '0x' + 'c1'.repeat(32) }),
    runChild(workerScript, { ...envBase, OP_HASH: '0x' + 'c2'.repeat(32) }),
  ]);

  assert.equal(r1.code, 0, r1.stderr);
  assert.equal(r2.code, 0, r2.stderr);
  assert.equal(JSON.parse(r1.stdout).denied, '', 'process 1 allowed to hold 100% of cap');
  assert.equal(JSON.parse(r2.stdout).denied, '', 'baseline: process 2 also allowed to hold 100% of cap (2x cap)');
});

test('Concurrency baseline: barrier-synchronized commit=true race on unlocked spend.json (Phase 1A/1B flip target)', async (t) => {
  const dir = withTempHome(t);
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ max_native_wei: '1000', allow_recipients: [DEST] }),
    { mode: 0o600 },
  );
  const goFile = join(dir, 'go');

  const workerScript = `
    import { existsSync, writeFileSync } from 'node:fs';
    import { encodeExecute } from ${JSON.stringify(KERNEL_MOD_URL)};
    import { loadPolicy, reserveSpend } from ${JSON.stringify(POLICY_MOD_URL)};
    const op = { sender: ${JSON.stringify(AA)}, callData: encodeExecute(${JSON.stringify(DEST)}, 1000n, '0x') };
    writeFileSync(process.env.READY_FILE, '1');
    while (!existsSync(process.env.GO_FILE)) {}
    const denied = reserveSpend(op, process.env.OP_HASH, loadPolicy(), true);
    console.log(JSON.stringify({ hash: process.env.OP_HASH, denied }));
  `;

  const envBase = { BLACKSMITH_HOME: dir, BLACKSMITH_POLICY: process.env.BLACKSMITH_POLICY, GO_FILE: goFile };
  const readyFiles = [0, 1, 2, 3].map((i) => join(dir, `ready-${i}`));
  const children = readyFiles.map((rf, i) =>
    runChild(workerScript, {
      ...envBase,
      READY_FILE: rf,
      OP_HASH: '0x' + `d${i}`.repeat(32),
    }),
  );

  // Wait deterministically until all 4 child processes have imported modules and reached the barrier.
  const deadline = Date.now() + 10_000;
  while (readyFiles.some((rf) => !readFileSafe(rf))) {
    if (Date.now() > deadline) throw new Error('timed out waiting for race workers');
    await new Promise((r) => setTimeout(r, 10));
  }
  writeFileSync(goFile, '1');

  const results = await Promise.all(children);
  for (const r of results) assert.equal(r.code, 0, r.stderr);

  const parsed = results.map((r) => JSON.parse(r.stdout));
  const allowed = parsed.filter((r) => r.denied === '');
  assert.ok(allowed.length >= 1, 'at least one commit must succeed');

  // Verify spend.json was written and check for lost updates if multiple writers raced.
  const disk = JSON.parse(readFileSync(join(dir, 'spend.json'), 'utf8'));
  assert.equal(disk.native, '1000', 'each writer commits 1000 wei on top of its own read of spend.json');
  if (allowed.length > 1) {
    // Lost-update proof: >1 process authorized 1000 wei each, yet disk records only 1000 wei total.
    assert.ok(
      BigInt(disk.native) < BigInt(allowed.length) * 1000n,
      'lost update: disk native total is less than sum of authorized commits',
    );
  }
});

function readFileSafe(path) {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return '';
  }
}

// ============================================================================
// 4. SESSIONLEAF.T.SOL GOLDEN HASH PARITY (ParamRule[] + ExecutionRule)
// ============================================================================

function referenceEncodePermBody({ index, target, sig, valueLimit, rules = [], executionRule = {}, operation = 0 }) {
  const head = [
    word(index),
    addrWord(target),
    selWord(sig),
    word(valueLimit),
    word(0x120),
    word(executionRule.validAfter || 0),
    word(executionRule.interval || 0),
    word(executionRule.runs || 0),
    word(operation),
  ];
  const tail = [word(rules.length)];
  for (const r of rules) {
    tail.push(word(r.offset), word(r.condition), bytes32Word(r.param));
  }
  return head.join('') + tail.join('');
}

function referenceEncodePerm(perm) {
  return '0x' + word(0x20) + referenceEncodePermBody(perm);
}

function referenceEncodeBatch(perms, proofs) {
  const bodies = perms.map(referenceEncodePermBody);
  let cursor = perms.length * 32;
  const arrOffsets = bodies.map((b) => {
    const off = cursor;
    cursor += b.length / 2;
    return word(off);
  });
  const arr = word(perms.length) + arrOffsets.join('') + bodies.join('');
  const proofBodies = proofs.map((p) => word(p.length) + p.map(bytes32Word).join(''));
  let pc = proofBodies.length * 32;
  const proofOffsets = proofBodies.map((b) => {
    const off = pc;
    pc += b.length / 2;
    return word(off);
  });
  const proofArr = word(proofBodies.length) + proofOffsets.join('') + proofBodies.join('');
  return '0x' + word(0x40) + word(0x40 + arr.length / 2) + arr + proofArr;
}

// Golden hashes locked by onchain-ui/contracts/test/SessionLeaf.t.sol (Solc 0.8.24).
const GOLDEN = {
  baseLeaf: '0xd4254abddf801fed6a9eafe0ed21295eea9cb69a686bb4a4976f6f22f15bdd61',
  singleProofTail: '0x367a4d49ebe510638f41eca78b1852a1dd6a968116f56e8b4309363e116290d3',
  batchTail: '0x0c912ba9af8b4e5c1ec1b0d815bcdb5fc8722ccee9c069ace957e1e540783574',
  singleParamRule: '0xf1e68125cf3ef0db58fb4601e62aaa6c3044bcdb42f22b4f64798d9dc1b17fc8',
  transferRecipientAndCap: '0xe918aa63b7493230684ae1eaca4f818e2aa7238ba4aefa662313a11880cee33f',
  allParamConditions: '0x11361e7432d0bab7ce486df1957b06ba567af217a231dd000a075b2241c03f77',
  executionRule: '0x267da30f59800b6805a38f8044a2bd0a2a5a22440de3de144d9768be26916344',
  paramRulesAndExecutionRule: '0x3c90a59ffdad53be02084aa9c71eaf6a51fcba6f6b4fa1a83bd474a7927978e8',
  delegateCallOperation: '0x62f2c7a0cddadb444b44d914263d78788450094d5810f92fc9692fccd77f1e74',
  batchTailVariableRules: '0xaa5943287a00ba087f211ceaadd8ececf7d70e2fcf4d44b283b873c4241b881e',
};

test('SessionLeaf parity: mcp/session-merkle.mjs matches SessionLeaf.t.sol for empty-rule vectors', () => {
  const base = { index: 0, target: TARGET_11, sig: '0xa9059cbb', valueLimit: 1000n };
  assert.equal(permissionLeaf(base), GOLDEN.baseLeaf);

  const singleTail = encodePermissionProof(base, ['0x' + 'abc'.padStart(64, '0')]);
  assert.equal(keccakHex(singleTail), GOLDEN.singleProofTail);

  const batchTail = encodeBatchProof(
    [base, { ...base, index: 1, sig: '0x095ea7b3' }],
    [['0x' + 'abc'.padStart(64, '0')], ['0x' + 'def'.padStart(64, '0')]],
  );
  assert.equal(keccakHex(batchTail), GOLDEN.batchTail);
});

test('SessionLeaf parity: ParamRule[] and ExecutionRule ABI layout matches Solidity golden hashes; session-merkle.mjs baseline gap recorded for Phase 1B', () => {
  const base = { index: 0, target: TARGET_11, sig: '0xa9059cbb', valueLimit: 1000n };

  const singleParamRule = {
    ...base,
    rules: [{ offset: 0, condition: 0, param: addrWord(DEST) }],
  };
  assert.equal(keccakHex(referenceEncodePerm(singleParamRule)), GOLDEN.singleParamRule);

  const transferRecipientAndCap = {
    index: 0,
    target: USDC,
    sig: '0xa9059cbb',
    valueLimit: 0n,
    rules: [
      { offset: 0, condition: 0, param: addrWord(DEST) },
      { offset: 32, condition: 4, param: word(1_000_000n) },
    ],
  };
  assert.equal(keccakHex(referenceEncodePerm(transferRecipientAndCap)), GOLDEN.transferRecipientAndCap);

  const allParamConditions = {
    ...base,
    rules: [
      { offset: 0, condition: 0, param: word(1n) },
      { offset: 32, condition: 1, param: word(2n) },
      { offset: 64, condition: 2, param: word(3n) },
      { offset: 96, condition: 3, param: word(4n) },
      { offset: 128, condition: 4, param: word(5n) },
      { offset: 160, condition: 5, param: word(6n) },
    ],
  };
  assert.equal(keccakHex(referenceEncodePerm(allParamConditions)), GOLDEN.allParamConditions);

  const executionRule = {
    ...base,
    executionRule: { validAfter: 1700000000, interval: 3600, runs: 24 },
  };
  assert.equal(keccakHex(referenceEncodePerm(executionRule)), GOLDEN.executionRule);

  const paramRulesAndExecutionRule = {
    index: 2,
    target: USDC,
    sig: '0xa9059cbb',
    valueLimit: 0n,
    rules: [
      { offset: 0, condition: 0, param: addrWord(DEST) },
      { offset: 32, condition: 4, param: word(1_000_000n) },
    ],
    executionRule: { validAfter: 1700000000, interval: 86400, runs: 7 },
  };
  assert.equal(keccakHex(referenceEncodePerm(paramRulesAndExecutionRule)), GOLDEN.paramRulesAndExecutionRule);

  const delegateCallOperation = { ...base, operation: 1 };
  assert.equal(keccakHex(referenceEncodePerm(delegateCallOperation)), GOLDEN.delegateCallOperation);

  const batchTailVar = referenceEncodeBatch(
    [
      paramRulesAndExecutionRule,
      {
        index: 3,
        target: USDC,
        sig: '0x095ea7b3',
        valueLimit: 0n,
        rules: [{ offset: 32, condition: 4, param: word(500_000n) }],
        executionRule: { validAfter: 0, interval: 0, runs: 0 },
      },
    ],
    [[word(0xabc)], [word(0xdef)]],
  );
  assert.equal(keccakHex(batchTailVar), GOLDEN.batchTailVariableRules);

  // Phase 1B flip target: current mcp/session-merkle.mjs ignores rules, executionRule, and operation,
  // collapsing all of them onto the zeroed base leaf hash.
  assert.equal(
    permissionLeaf(singleParamRule),
    GOLDEN.baseLeaf,
    'baseline: session-merkle.mjs ignores rules[] (flip to GOLDEN.singleParamRule in Phase 1B)',
  );
  assert.equal(
    permissionLeaf(executionRule),
    GOLDEN.baseLeaf,
    'baseline: session-merkle.mjs ignores executionRule (flip to GOLDEN.executionRule in Phase 1B)',
  );
  assert.equal(
    permissionLeaf(delegateCallOperation),
    GOLDEN.baseLeaf,
    'baseline: session-merkle.mjs ignores operation (flip to GOLDEN.delegateCallOperation in Phase 1B)',
  );
});
