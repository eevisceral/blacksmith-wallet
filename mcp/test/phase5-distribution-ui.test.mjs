import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeExecute, SESSION_KEY_VALIDATOR } from '../../onchain-ui/kernel.mjs';
import {
  classifySessionState,
  decodeSessionData,
  decodeSessionNonces,
  encodeSessionDataCall,
  encodeSessionDisableUserOpCallData,
  encodeSessionNoncesCall,
  formatSessionExpiry,
  PERPETUAL_VALID_UNTIL,
  readSessionStatus,
} from '../../onchain-ui/sessions.mjs';
import { checkDist, checkRecords } from '../../onchain-ui/dev/pin-check.mjs';
import { PAGE_BYTES, PAGE_CHUNKS } from '../../onchain-ui/host-pin.mjs';
import { encryptKeystore, keccak256 } from '../eth-crypto.mjs';
import {
  castKeyAddress,
  castMktx,
  castSign,
  castVerify,
  resolveSignerBackend,
  signerBackendInfo,
} from '../cast-sign.mjs';
import { secp256k1RecoverAddress, secp256k1SignDigest } from '../signer-worker.mjs';
import { listTemplates, loadTemplate, TEMPLATE_NAMES, validateAllTemplates } from '../templates.mjs';
import { parsePolicyDocument, resolveNamespacePolicy } from '../policy-schema.mjs';
import { loadPolicy, policyCheck, policyEvaluate, reserveSpend } from '../policy.mjs';
import { activeNamespace, namespaceDir, normalizeNamespace } from '../namespace.mjs';
import {
  encodeDisableSessionExecute,
  sessionCreate,
  sessionListLocal,
  sessionLock,
  sessionsPath,
  sessionStatus,
  sessionUnlock,
  unlockedSession,
  decodeNoncesResult,
  decodeSessionDataResult,
} from '../session.mjs';
import { appendAuditEvent, auditLogPath, readAuditLog, verifyAuditChain } from '../audit.mjs';
import { tripBreaker } from '../monitor.mjs';
import { runInit } from '../init-cli.mjs';
import { formatDoctorReport, runDoctor, runDoctorCli } from '../doctor-cli.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const MCP_DIR = join(HERE, '..');
const ROOT_DIR = join(MCP_DIR, '..');

const ANVIL_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const ANVIL_ADDR = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const SENDER = '0x1111111111111111111111111111111111111111';
const RECIP_A = '0x2222222222222222222222222222222222222222';
const RECIP_B = '0x3333333333333333333333333333333333333333';
const SESSION_ADDR = '0x4444444444444444444444444444444444444444';

function mkTempHome(t) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p5-'));
  t.after(() => {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
    }
  });
  return dir;
}

function makeNativeOp(to, valueWei, nonce = 0n) {
  return {
    sender: SENDER,
    nonce,
    initCode: '0x',
    callData: encodeExecute(to, BigInt(valueWei), '0x'),
    callGasLimit: 100000n,
    verificationGasLimit: 100000n,
    preVerificationGas: 21000n,
    maxFeePerGas: 1000000000n,
    maxPriorityFeePerGas: 1000000000n,
    paymasterAndData: '0x',
    signature: '0x',
  };
}

test('Package metadata: @blacksmith-wallet/mcp has zero runtime deps and valid bin entries', () => {
  const pkg = JSON.parse(readFileSync(join(MCP_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@blacksmith-wallet/mcp');
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.type, 'module');

  const requiredBins = [
    'blacksmith-mcp',
    'blacksmith-signerd',
    'blacksmith-init',
    'blacksmith-doctor',
    'blacksmith-approve',
    'blacksmith-panic',
  ];
  for (const binName of requiredBins) {
    assert.ok(pkg.bin[binName], `missing bin entry ${binName}`);
    const full = join(MCP_DIR, pkg.bin[binName]);
    assert.ok(existsSync(full), `bin target missing on disk: ${full}`);
  }
  assert.ok(pkg.exports && pkg.exports['.'] && pkg.exports['./templates'] && pkg.exports['./signer-worker']);
  assert.ok(Array.isArray(pkg.files) && pkg.files.includes('templates/*.json'));
});

test('Curated Policy Templates: all templates validate strictly against Policy Engine v2 schema', () => {
  assert.deepEqual(
    [...TEMPLATE_NAMES].sort(),
    ['defi-allowlist', 'gas-only-relayer', 'read-only-observer', 'treasury-dca'],
  );

  const validated = validateAllTemplates();
  assert.equal(validated.length, 4);
  for (const v of validated) {
    assert.equal(v.valid, true);
    assert.equal(v.version, 2);
    assert.ok(existsSync(v.file));
  }

  const catalog = listTemplates();
  assert.equal(catalog.length, 4);

  // Overrides merge and re-validate
  const custom = loadTemplate('treasury-dca', {
    allow_recipients: [RECIP_A],
    max_native_wei: '123456789',
    require_signed_policy: true,
    namespaces: {
      'dca-bot': {
        max_native_wei: '50000000',
        allow_recipients: [RECIP_A],
      },
    },
  });
  assert.equal(custom.parsed.version, 2);
  assert.equal(custom.parsed.max_native_wei, 123456789n);
  assert.equal(custom.parsed.require_signed_policy, true);
  assert.deepEqual(custom.parsed.allow_recipients, [RECIP_A]);
  assert.equal(custom.parsed.namespaces['dca-bot'].max_native_wei, 50000000n);

  const cleared = loadTemplate('treasury-dca', { allow_recipients: [] });
  assert.deepEqual(cleared.raw.allow_recipients, []);
  assert.deepEqual(cleared.parsed.allow_recipients, []);
  for (const flag of ['require_signed_policy', 'require_dry_run_first']) {
    assert.equal(loadTemplate('treasury-dca', { [flag]: false }).parsed[flag], false);
    assert.throws(() => loadTemplate('treasury-dca', { [flag]: 'false' }), /boolean/);
  }
  assert.throws(() => loadTemplate('treasury-dca', { allow_recipients: 'none' }), /array/);

  // Reject unknown template and invalid override address
  assert.throws(() => loadTemplate('does-not-exist'), /Unknown policy template/i);
  assert.throws(
    () => loadTemplate('treasury-dca', { namespaces: { '../bad': { max_native_wei: '1' } } }),
    /Invalid agent namespace/i,
  );
});

test('Isolated Zero-Foundry Signer Worker: decrypt, personal/raw sign, verify, and EIP-1559 mktx parity', (t) => {
  const dir = mkTempHome(t);
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  t.after(() => {
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
  });

  assert.equal(resolveSignerBackend(), 'worker');
  const info = signerBackendInfo({ fresh: true });
  assert.equal(info.active, 'worker');
  assert.ok(existsSync(info.workerPath));

  const ks = encryptKeystore(ANVIL_KEY, 'strong-pass-123', ANVIL_ADDR);
  const ksPath = join(dir, 'owner.json');
  const pwPath = join(dir, 'pw');
  writeFileSync(ksPath, JSON.stringify(ks) + '\n', { mode: 0o600 });
  writeFileSync(pwPath, 'strong-pass-123\n', { mode: 0o600 });
  chmodSync(ksPath, 0o600);
  chmodSync(pwPath, 0o600);

  // Address check
  assert.equal(castKeyAddress(ksPath, pwPath).toLowerCase(), ANVIL_ADDR);

  // Wrong passphrase fails MAC check
  const badPw = join(dir, 'bad-pw');
  writeFileSync(badPw, 'wrong-pass', { mode: 0o600 });
  assert.throws(() => castKeyAddress(ksPath, badPw), /MAC mismatch|wrong passphrase/i);

  // Personal sign & verify
  const hash = keccak256(Buffer.from('blacksmith-phase5-worker-test'));
  const personalSig = castSign(ksPath, pwPath, hash, { personal: true });
  assert.match(personalSig, /^0x[0-9a-f]{130}$/);
  assert.equal(castVerify(ANVIL_ADDR, hash, personalSig, { personal: true }), true);
  assert.equal(castVerify(RECIP_A, hash, personalSig, { personal: true }), false);
  assert.equal(castVerify(ANVIL_ADDR, hash, personalSig, { personal: false }), false);

  // Raw (--no-hash) sign & verify
  const rawSig = castSign(ksPath, pwPath, hash, { personal: false });
  assert.match(rawSig, /^0x[0-9a-f]{130}$/);
  assert.equal(castVerify(ANVIL_ADDR, hash, rawSig, { personal: false }), true);
  assert.equal(castVerify(ANVIL_ADDR, hash, rawSig, { personal: true }), false);

  // Low-S EIP-2 canonical check & direct ecrecover parity
  const sVal = BigInt('0x' + rawSig.slice(66, 130));
  const halfN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n >> 1n;
  assert.ok(sVal <= halfN, 'signature s must be EIP-2 low-S');
  const directSig = secp256k1SignDigest(Buffer.from(ANVIL_KEY.slice(2), 'hex'), Buffer.from(hash.slice(2), 'hex'));
  assert.equal(directSig.signature, rawSig);
  assert.equal(secp256k1RecoverAddress(Buffer.from(hash.slice(2), 'hex'), rawSig), ANVIL_ADDR);

  // EIP-1559 raw tx signing (type 0x02)
  const rawTx = castMktx(ksPath, pwPath, {
    chainId: 1,
    nonce: 7n,
    gas: 210000n,
    maxPriorityFeePerGas: 1000000000n,
    maxFeePerGas: 20000000000n,
    value: 0n,
    to: RECIP_A,
    data: '0x12345678',
  });
  assert.ok(rawTx.startsWith('0x02'), 'EIP-1559 tx must start with 0x02');
  assert.ok(rawTx.length > 140);
});

test('init-cli + doctor-cli: end-to-end onboarding, policy signing, health checks, and failure detection', async (t) => {
  const dir = mkTempHome(t);
  const passFile = join(dir, 'pass.txt');
  writeFileSync(passFile, 'init-test-passphrase\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);

  const prevHome = process.env.BLACKSMITH_HOME;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  t.after(() => {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevPass === undefined) delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
    else process.env.BLACKSMITH_KEYSTORE_PASS_FILE = prevPass;
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
  });

  // 1. Run blacksmith-init non-interactively with keystores, policy signature, signerd, and namespace
  let initOut = '';
  const initRes = await runInit(
    [
      '--home',
      dir,
      '--template',
      'treasury-dca',
      '--recipients',
      `${RECIP_A},${RECIP_B}`,
      '--namespace',
      'dca-bot',
      '--pass-file',
      passFile,
      '--generate-owner',
      '--generate-relayer',
      '--sign-policy',
      '--signerd',
      '--non-interactive',
      '--json',
    ],
    { stdout: (s) => (initOut += s), interactive: false },
  );
  assert.equal(initRes.exitCode, 0);
  const initJson = JSON.parse(initOut);
  assert.equal(initJson.template, 'treasury-dca');
  assert.equal(initJson.namespace, 'dca-bot');
  assert.ok(initJson.owner && /^0x[0-9a-f]{40}$/i.test(initJson.owner.address));
  assert.ok(initJson.relayer && /^0x[0-9a-f]{40}$/i.test(initJson.relayer.address));
  assert.ok(initJson.policySignature && initJson.policySignature.signer === initJson.owner.address.toLowerCase());
  assert.ok(existsSync(join(dir, 'signerd.json')));
  assert.ok(initJson.mcpConfigs.cursor.config.mcpServers.blacksmith.args.includes('--namespace'));
  assert.ok(initJson.mcpConfigs.claudeDesktop.config.mcpServers.blacksmith.args.includes('--signerd'));
  assert.equal(initOut.includes('init-test-passphrase'), false, 'passphrase must never appear in init output');

  // Verify mode 0600 on generated files
  for (const fname of ['policy.json', 'policy.json.sig', 'keystore.json', 'relayer.keystore.json', 'signerd.json']) {
    const mode = statSync(join(dir, fname)).mode & 0o777;
    assert.equal(mode, 0o600, `${fname} must be mode 0600`);
  }

  // Signed policy loads cleanly with requireSignedPolicy: true
  const loadedPol = loadPolicy({ policyFile: join(dir, 'policy.json'), requireSignedPolicy: true });
  assert.equal(loadedPol.signed, true);
  assert.equal(loadedPol.version, 2);

  // 2. Run blacksmith-doctor against healthy setup + mocked RPC
  const mockJrpc = async (_url, method) => {
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_blockNumber') return '0x123456';
    throw new Error('unexpected rpc method ' + method);
  };
  let docOut = '';
  const docRes = await runDoctorCli(['--home', dir, '--namespace', 'dca-bot', '--rpc', 'http://127.0.0.1:8545', '--chain', '1'], {
    stdout: (s) => (docOut += s),
    jrpcFn: mockJrpc,
  });
  assert.equal(docRes.exitCode, 0);
  assert.equal(docRes.report.ok, true);
  assert.ok(docOut.includes('Result: PASS'));
  assert.ok(formatDoctorReport(docRes.report).includes('[OK  ] policy'));

  // 3. Doctor detects loose permissions (0644 on keystore)
  chmodSync(join(dir, 'keystore.json'), 0o644);
  const badPerm = await runDoctor({ homeDir: dir, offline: true });
  assert.equal(badPerm.ok, false);
  assert.equal(badPerm.checks.find((c) => c.id === 'permissions').status, 'fail');
  chmodSync(join(dir, 'keystore.json'), 0o600);

  // 4. Doctor detects tampered policy.json against policy.json.sig
  const origPolicy = readFileSync(join(dir, 'policy.json'), 'utf8');
  const tamperedPol = JSON.parse(origPolicy);
  tamperedPol.max_native_wei = '999999999999999999999';
  writeFileSync(join(dir, 'policy.json'), JSON.stringify(tamperedPol, null, 2) + '\n', { mode: 0o600 });
  const badPol = await runDoctor({ homeDir: dir, offline: true });
  assert.equal(badPol.ok, false);
  assert.equal(badPol.checks.find((c) => c.id === 'policy').status, 'fail');
  writeFileSync(join(dir, 'policy.json'), origPolicy, { mode: 0o600 });

  // 5. Doctor detects TRIPPED circuit breaker
  tripBreaker({ homeDir: dir, reason: 'test trip', rule: 'test_rule', actor: 'test' });
  const badBreaker = await runDoctor({ homeDir: dir, offline: true });
  assert.equal(badBreaker.ok, false);
  assert.equal(badBreaker.checks.find((c) => c.id === 'breaker').status, 'fail');

  // 6. Doctor detects tampered audit.jsonl
  const auditFile = auditLogPath(dir);
  const rawAudit = readFileSync(auditFile, 'utf8');
  writeFileSync(auditFile, rawAudit.replace('test trip', 'tampered!'), { mode: 0o600 });
  const badAudit = await runDoctor({ homeDir: dir, offline: true });
  assert.equal(badAudit.ok, false);
  assert.equal(badAudit.checks.find((c) => c.id === 'audit').status, 'fail');
});

test('Multi-agent delegation namespaces: isolated session keys, rolling spend budgets, rate limits, and audit attribution', (t) => {
  const dir = mkTempHome(t);
  const passFile = join(dir, 'pass');
  writeFileSync(passFile, 'ns-pass-123\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);

  const prevHome = process.env.BLACKSMITH_HOME;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  const prevNs = process.env.BLACKSMITH_NAMESPACE;
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  delete process.env.BLACKSMITH_NAMESPACE;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
  t.after(() => {
    sessionLock('*');
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevPass === undefined) delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
    else process.env.BLACKSMITH_KEYSTORE_PASS_FILE = prevPass;
    if (prevNs === undefined) delete process.env.BLACKSMITH_NAMESPACE;
    else process.env.BLACKSMITH_NAMESPACE = prevNs;
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
  });

  // Namespace ID validation
  assert.equal(normalizeNamespace('trader-1'), 'trader-1');
  assert.equal(normalizeNamespace('default'), '');
  assert.equal(normalizeNamespace(''), '');
  assert.throws(() => normalizeNamespace('../escape'), /Invalid agent namespace/i);
  assert.throws(() => normalizeNamespace('bad space'), /Invalid agent namespace/i);

  // Parent treasury policy with 2 sub-agent namespaces (parent ceiling = 1.5 ETH; each agent = 1.0 ETH)
  const rawPol = {
    version: 2,
    max_native_wei: '1500000000000000000',
    allow_recipients: [RECIP_A, RECIP_B],
    require_dry_run_first: true,
    namespaces: {
      'agent-a': {
        label: 'Agent A',
        max_native_wei: '1000000000000000000',
        allow_recipients: [RECIP_A],
        rate_limits: { max_ops_per_hour: 1 },
      },
      'agent-b': {
        label: 'Agent B',
        max_native_wei: '1000000000000000000',
        allow_recipients: [RECIP_B],
        rate_limits: { max_ops_per_hour: 2 },
      },
    },
  };
  const pol = parsePolicyDocument(rawPol);
  pol.missing = false;

  // Fail-closed for undeclared namespace
  assert.throws(() => resolveNamespacePolicy(pol, 'rogue-agent'), /unknown agent namespace/i);
  const evRogue = policyEvaluate(makeNativeOp(RECIP_A, 1000n), pol, { namespace: 'rogue-agent' });
  assert.equal(evRogue.action, 'DENY');

  // Recipient isolation between agent-a and agent-b
  assert.equal(policyCheck(makeNativeOp(RECIP_A, 1000n), pol, { namespace: 'agent-a' }), '');
  assert.match(policyCheck(makeNativeOp(RECIP_B, 1000n), pol, { namespace: 'agent-a' }), /allowlist/i);
  assert.equal(policyCheck(makeNativeOp(RECIP_B, 1000n), pol, { namespace: 'agent-b' }), '');
  assert.match(policyCheck(makeNativeOp(RECIP_A, 1000n), pol, { namespace: 'agent-b' }), /allowlist/i);

  // Spend & rate-limit isolation:
  // 1. agent-a spends 0.8 ETH -> succeeds
  const now = 1_750_000_000_000;
  const opA1 = makeNativeOp(RECIP_A, 800_000_000_000_000_000n, 0n);
  const hA1 = keccak256(Buffer.from('op-a-1'));
  assert.equal(reserveSpend(opA1, hA1, pol, true, { namespace: 'agent-a', now, chainId: 1 }), '');

  // 2. agent-a second op hits agent-a's 1 op/hour rate limit
  const opA2 = makeNativeOp(RECIP_A, 10_000_000_000_000_000n, 1n);
  const hA2 = keccak256(Buffer.from('op-a-2'));
  assert.match(
    reserveSpend(opA2, hA2, pol, true, { namespace: 'agent-a', now: now + 1000, chainId: 1 }),
    /namespace "agent-a":.*rate limit/i,
  );

  // 3. agent-b is NOT blocked by agent-a's rate limit, and can spend 0.6 ETH (total 1.4 ETH <= 1.5 ETH parent ceiling)
  const opB1 = makeNativeOp(RECIP_B, 600_000_000_000_000_000n, 2n);
  const hB1 = keccak256(Buffer.from('op-b-1'));
  assert.equal(reserveSpend(opB1, hB1, pol, true, { namespace: 'agent-b', now: now + 2000, chainId: 1 }), '');

  // 4. agent-b tries to spend another 0.3 ETH (within agent-b's 1.0 ETH sub-budget, but total 1.7 ETH > 1.5 ETH parent ceiling!)
  const opB2 = makeNativeOp(RECIP_B, 300_000_000_000_000_000n, 3n);
  const hB2 = keccak256(Buffer.from('op-b-2'));
  assert.match(
    reserveSpend(opB2, hB2, pol, true, { namespace: 'agent-b', now: now + 3000, chainId: 1 }),
    /lifetime native\+prefund/i,
  );

  // Session-key isolation per namespace
  assert.equal(sessionsPath('agent-a'), join(namespaceDir(dir, 'agent-a'), 'sessions.json'));
  const skA = sessionCreate({ targets: [RECIP_A], selectors: ['0xa9059cbb'], namespace: 'agent-a' });
  const skB = sessionCreate({ targets: [RECIP_B], selectors: ['0xa9059cbb'], namespace: 'agent-b' });
  assert.equal(sessionListLocal('agent-a').length, 1);
  assert.equal(sessionListLocal('agent-b').length, 1);
  assert.equal(sessionListLocal('').length, 0);

  sessionUnlock(skA.address, 'agent-a');
  assert.equal(unlockedSession('agent-a').address.toLowerCase(), skA.address.toLowerCase());
  assert.equal(unlockedSession('agent-b'), null);
  assert.equal(sessionStatus('agent-a').unlocked, true);
  assert.equal(sessionStatus('agent-b').unlocked, false);

  // Audit attribution per namespace
  appendAuditEvent({ event: 'SIGN_ALLOW', namespace: 'agent-a', actor: `session:${skA.address}`, decision: 'ALLOW', result: 'ok' }, { homeDir: dir, now });
  appendAuditEvent({ event: 'SIGN_ALLOW', namespace: 'agent-b', actor: `session:${skB.address}`, decision: 'ALLOW', result: 'ok' }, { homeDir: dir, now: now + 100 });
  assert.equal(verifyAuditChain({ homeDir: dir }).ok, true);
  assert.equal(readAuditLog({ homeDir: dir, namespace: 'agent-a' }).length, 1);
  assert.equal(readAuditLog({ homeDir: dir, namespace: 'agent-b' }).length, 1);
  assert.equal(readAuditLog({ homeDir: dir }).length, 2);
  assert.equal(activeNamespace('agent-a'), 'agent-a');
});

test('onchain-ui session-key visibility & revoke UI helpers, parity, and EIP-170 freeze budget', async () => {
  // 1. Calldata encoding parity with MCP session.mjs
  const uiDisable = encodeSessionDisableUserOpCallData(SESSION_ADDR);
  const mcpDisable = encodeDisableSessionExecute(SESSION_ADDR);
  assert.equal(uiDisable, mcpDisable);

  // 2. SessionKeyValidator nonces + sessionData decoding and state classification
  assert.ok(encodeSessionNoncesCall(SENDER).startsWith('0x7ecebe00'));
  assert.ok(encodeSessionDataCall(SESSION_ADDR, SENDER).startsWith('0x52721fdd'));

  const packNonces = (last, invalid) =>
    '0x' + BigInt(last).toString(16).padStart(64, '0') + BigInt(invalid).toString(16).padStart(64, '0');
  const packData = ({ root = '0x' + 'aa'.repeat(32), validAfter = 0, validUntil, paymaster = '0x' + '00'.repeat(20), nonce }) =>
    '0x' +
    root.slice(2).padStart(64, '0') +
    BigInt(validAfter).toString(16).padStart(64, '0') +
    BigInt(validUntil).toString(16).padStart(64, '0') +
    paymaster.slice(2).padStart(64, '0') +
    BigInt(nonce).toString(16).padStart(64, '0');

  for (const decode of [decodeSessionNonces, decodeSessionData, decodeNoncesResult, decodeSessionDataResult]) {
    for (const bad of ['0x', '0x00', null, '0x' + 'ff'.repeat(161)]) {
      assert.throws(() => decode(bad), /Invalid session/);
    }
  }
  const nonces = decodeSessionNonces(packNonces(5, 2));
  assert.equal(nonces.lastNonce, 5n);
  assert.equal(nonces.invalidNonce, 2n);

  const nowSec = 1_800_000_000;
  const activeData = decodeSessionData(packData({ validUntil: nowSec + 3600, nonce: 3 }));
  assert.equal(classifySessionState(activeData, 2n, nowSec), 'active');
  const scheduled = { ...activeData, validAfter: nowSec + 1 };
  assert.equal(classifySessionState(scheduled, 2n, nowSec), 'scheduled');
  assert.equal(classifySessionState(scheduled, 2n, nowSec + 1), 'active');
  assert.equal(classifySessionState(scheduled, 3n, nowSec), 'revoked');
  assert.equal(classifySessionState(activeData, 3n, nowSec), 'revoked');
  assert.equal(classifySessionState({ ...activeData, validUntil: nowSec - 10 }, 2n, nowSec), 'expired');
  assert.equal(classifySessionState({ ...activeData, validUntil: 0 }, 2n, nowSec), 'inactive');
  assert.equal(formatSessionExpiry(PERPETUAL_VALID_UNTIL), 'No expiry');
  assert.equal(formatSessionExpiry(0), 'Not enabled');

  // 3. readSessionStatus end-to-end with mocked RPC callFn
  const status = await readSessionStatus(
    SENDER,
    SESSION_ADDR,
    async (to, data) => {
      assert.equal(to.toLowerCase(), SESSION_KEY_VALIDATOR.toLowerCase());
      if (data.startsWith('0x7ecebe00')) return packNonces(4, 1);
      if (data.startsWith('0x52721fdd')) {
        return packData({ root: '0x' + '00'.repeat(32), validUntil: nowSec + 7200, nonce: 4 });
      }
      throw new Error('unexpected selector');
    },
    nowSec,
  );
  assert.equal(status.state, 'active');
  assert.equal(status.canRevoke, true);
  assert.equal(status.unrestricted, true);
  assert.equal(status.nonce, '4');
  assert.equal(status.invalidNonce, '1');

  // 4. Session-key UI page contains inspection & revoke controls while keeping V1 freeze inputs untouched
  const html = readFileSync(join(ROOT_DIR, 'onchain-ui/sessions.html'), 'utf8');
  for (const id of ['sessBox', 'sessIn', 'sessCheck', 'sessList', 'sessEmpty', 'connect']) {
    assert.ok(html.includes(`id="${id}"`), `onchain-ui/sessions.html missing #${id}`);
  }
  assert.ok(existsSync(join(ROOT_DIR, 'onchain-ui/sessions-ui.mjs')));

  // 5. V1 freeze pin stays intact and projected V2 freeze stays well under 16 EIP-170 chunks (393,216 B)
  const pin = checkRecords();
  const dist = checkDist(pin);
  assert.equal(dist.chunks, PAGE_CHUNKS);
  assert.equal(dist.chunks, Math.ceil(PAGE_BYTES / 24576));
  const sessionsBytes =
    readFileSync(join(ROOT_DIR, 'onchain-ui/sessions.mjs')).length +
    readFileSync(join(ROOT_DIR, 'onchain-ui/sessions-ui.mjs')).length;
  const projectedV2Bytes = PAGE_BYTES + sessionsBytes + html.length;
  const projectedChunks = Math.ceil(projectedV2Bytes / 24576);
  assert.ok(projectedChunks <= 16, `projected V2 freeze chunks (${projectedChunks}) must stay <= 16`);
});
