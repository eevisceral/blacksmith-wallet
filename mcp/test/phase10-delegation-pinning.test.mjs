import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { encodeExecute, encodeTransfer } from '../../onchain-ui/kernel.mjs';
import { hexBuf, keccak256, privateToAddress, randomPrivateKeyBytes } from '../eth-crypto.mjs';
import { secp256k1SignDigest } from '../signer-worker.mjs';
import { writeKeystore } from '../keystore.mjs';
import { parsePolicyDocument } from '../policy-schema.mjs';
import { loadPolicy, policyStatus, policyCanonicalHash, policyEvaluate, reserveSpend, signPolicyFile } from '../policy.mjs';
import {
  MAX_DELEGATION_DEPTH,
  attenuatePolicy,
  delegationRevocationsPath,
  listDelegations,
  mintDelegationToken,
  revokeDelegation,
  saveDelegation,
  verifyDelegationChain,
  verifyDelegationRevocationChain,
} from '../delegation.mjs';
import {
  computeIntegrityManifest,
  verifyIntegrityManifest,
} from '../integrity.mjs';
import { bumpRevocationEpoch, recordTombstone } from '../tombstone.mjs';
import { BREAKER_STATES, getBreakerState } from '../monitor.mjs';
import { readAuditLog } from '../audit.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { runDoctor } from '../doctor-cli.mjs';
import { callTool } from '../tools.mjs';
import { purgeAllSignedSessions } from '../aa-sign.mjs';
import { sessionLock } from '../session.mjs';
import { createPrng, forAll } from './pbt.mjs';

const PERSONAL_PREFIX = Buffer.from('\x19Ethereum Signed Message:\n32', 'utf8');
const SENDER = '0x1111111111111111111111111111111111111111';
const RECIP_A = '0x2222222222222222222222222222222222222222';
const RECIP_B = '0x3333333333333333333333333333333333333333';
const RECIP_C = '0x4444444444444444444444444444444444444444';
const ROGUE = '0x9999999999999999999999999999999999999999';
const TOKEN_A = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const TOKEN_B = '0x6b175474e89094c44da98b954eedeac495271d0f';
const ROUTER = '0x7777777777777777777777777777777777777777';
const SEL_A = '12345678';
const SEL_B = 'abcdef01';
const SEVERITY = { ALLOW: 0, APPROVE: 1, DENY: 2 };

function makeKeypair() {
  const priv = randomPrivateKeyBytes();
  const address = privateToAddress(priv).toLowerCase();
  const signFn = (hash32) => {
    const digest = hexBuf(keccak256(Buffer.concat([PERSONAL_PREFIX, hexBuf(hash32)])));
    return secp256k1SignDigest(priv, digest).signature;
  };
  return { priv, address, signFn };
}

function withTempHome(t, extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p10-'));
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  const prevSock = process.env.BLACKSMITH_SIGNERD_SOCK;
  const prevBackend = process.env.BLACKSMITH_SIGNER_BACKEND;
  const passFile = join(dir, 'pass.txt');
  const pass = 'test-passphrase-phase10';
  writeFileSync(passFile, pass + '\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  process.env.BLACKSMITH_SIGNER_BACKEND = 'worker';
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
    if (prevBackend === undefined) delete process.env.BLACKSMITH_SIGNER_BACKEND;
    else process.env.BLACKSMITH_SIGNER_BACKEND = prevBackend;
    for (const [k, v] of Object.entries(prevExtra)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    rmSync(dir, { recursive: true, force: true });
  });

  return { dir, passFile, pass };
}

function makeFakeRepoRoot(t) {
  const root = mkdtempSync(join(tmpdir(), 'bs-p10-repo-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const write = (rel, content) => {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  };
  write('SKILL.md', '# Blacksmith Operator Manual\nDo not leak keys.\n');
  write('mcp/policy.mjs', 'export const POLICY_ENGINE = 2;\n');
  write('mcp/tools.mjs', 'export const TOOLS = [];\n');
  write('mcp/daemon/signerd.mjs', 'export function startSignerd() {}\n');
  write('onchain-ui/kernel.mjs', 'export const KERNEL = "0.2.4";\n');
  return root;
}

function makeOp(callData, overrides = {}) {
  return {
    sender: SENDER,
    nonce: 0n,
    initCode: '0x',
    callData,
    callGasLimit: 100_000n,
    verificationGasLimit: 150_000n,
    preVerificationGas: 50_000n,
    maxFeePerGas: 10_000_000_000n, // prefund = 300_000 * 10 gwei = 0.003 ETH
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: '0x',
    ...overrides,
  };
}

function makeRootPolicy(ownerAddr, overrides = {}) {
  const doc = {
    version: 2,
    max_native_wei: '1000000000000000000', // 1 ETH
    max_erc20: { [TOKEN_A]: '1000000', [TOKEN_B]: '500000' },
    allow_recipients: [RECIP_A, RECIP_B, RECIP_C, TOKEN_A, TOKEN_B, ROUTER],
    windows: {
      '1h': {
        max_native_wei: '800000000000000000',
        max_erc20: { [TOKEN_A]: '800000' },
      },
    },
    gas_limits: {
      max_fee_per_gas_wei: '50000000000',
      max_priority_fee_per_gas_wei: '5000000000',
      max_prefund_wei: '100000000000000000',
      min_relayer_balance_wei: '10000000000000000',
    },
    contracts: {
      [ROUTER]: {
        selectors: {
          ['0x' + SEL_A]: { action: 'allow', max_value_wei: '500000000000000000' },
          ['0x' + SEL_B]: { action: 'approve', max_value_wei: '200000000000000000' },
        },
      },
    },
    require_approval_above: {
      native_wei: '600000000000000000',
    },
    ...overrides,
  };
  const parsed = parsePolicyDocument(doc);
  return {
    ...parsed,
    signed: true,
    policySigner: ownerAddr,
    policyHash: policyCanonicalHash(doc),
    missing: false,
  };
}

// =============================================================================
// 1. Multi-hop UCAN/Macaroon attenuation & atomic ancestor spend enforcement
// =============================================================================

test('delegation: multi-hop monotonic attenuation (depth 1 -> 2 -> 3) and atomic ancestor spend caps', (t) => {
  const { dir } = withTempHome(t);
  const owner = makeKeypair();
  const agentA = makeKeypair();
  const agentB1 = makeKeypair();
  const agentB2 = makeKeypair();
  const agentC = makeKeypair();

  const rootPol = makeRootPolicy(owner.address);
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  // Hop 1: Owner -> Agent A (0.5 ETH, RECIP_A/RECIP_B/TOKEN_A, max_depth=2, 1h TTL)
  const hop1 = mintDelegationToken({
    issuer: owner.address,
    delegate: agentA.address,
    rootPolicyHash: rootPol.policyHash,
    parentPolicy: rootPol,
    account: SENDER,
    chainId: 1,
    validAfter: nowSec - 10,
    validUntil: nowSec + 3600,
    maxDepth: 2,
    caveats: {
      max_native_wei: '500000000000000000', // 0.5 ETH
      max_erc20: { [TOKEN_A]: '500000' },
      allow_recipients: [RECIP_A, RECIP_B, TOKEN_A],
    },
    signFn: owner.signFn,
    now: nowMs,
  });

  // Hop 2a: Agent A -> Agent B1 (0.35 ETH, RECIP_A/TOKEN_A, max_depth=1, 30m TTL)
  const v1 = verifyDelegationChain([hop1], {
    policy: rootPol,
    expectedOwner: owner.address,
    now: nowMs,
    homeDir: dir,
  });
  const hop2a = mintDelegationToken({
    issuer: agentA.address,
    delegate: agentB1.address,
    parentToken: hop1,
    parentPolicy: v1.effectivePolicy,
    validAfter: nowSec,
    validUntil: nowSec + 1800,
    maxDepth: 1,
    caveats: {
      max_native_wei: '350000000000000000', // 0.35 ETH
      max_erc20: { [TOKEN_A]: '200000' },
      allow_recipients: [RECIP_A, TOKEN_A],
    },
    signFn: agentA.signFn,
    now: nowMs,
  });

  // Hop 2b: Agent A -> Agent B2 (0.35 ETH, RECIP_B, max_depth=0)
  const hop2b = mintDelegationToken({
    issuer: agentA.address,
    delegate: agentB2.address,
    parentToken: hop1,
    parentPolicy: v1.effectivePolicy,
    validAfter: nowSec,
    validUntil: nowSec + 1800,
    maxDepth: 0,
    caveats: {
      max_native_wei: '350000000000000000', // 0.35 ETH
      allow_recipients: [RECIP_B],
    },
    signFn: agentA.signFn,
    now: nowMs,
  });

  // Hop 3: Agent B1 -> Agent C (0.05 ETH, RECIP_A only, max_depth=0, 10m TTL)
  const v2 = verifyDelegationChain([hop1, hop2a], {
    policy: rootPol,
    expectedOwner: owner.address,
    now: nowMs,
    homeDir: dir,
  });
  const hop3 = mintDelegationToken({
    issuer: agentB1.address,
    delegate: agentC.address,
    parentToken: hop2a,
    parentPolicy: v2.effectivePolicy,
    validAfter: nowSec,
    validUntil: nowSec + 600,
    maxDepth: 0,
    caveats: {
      max_native_wei: '50000000000000000', // 0.05 ETH
      allow_recipients: [RECIP_A],
    },
    signFn: agentB1.signFn,
    now: nowMs,
  });

  // Persist and verify chain resolution by leaf ID
  saveDelegation(hop1, { homeDir: dir });
  saveDelegation(hop2a, { homeDir: dir });
  saveDelegation(hop2b, { homeDir: dir });
  saveDelegation(hop3, { homeDir: dir });

  const v3 = verifyDelegationChain(hop3.id, {
    policy: rootPol,
    expectedOwner: owner.address,
    now: nowMs,
    homeDir: dir,
    account: SENDER,
    chainId: 1,
  });
  assert.equal(v3.ok, true);
  assert.equal(v3.depth, 3);
  assert.equal(v3.effectivePolicy.max_native_wei, 50_000_000_000_000_000n);

  // Agent C: 0.04 ETH + 0.003 ETH prefund = 0.043 ETH <= 0.05 ETH -> ALLOW
  const okOp = makeOp(encodeExecute(RECIP_A, 40_000_000_000_000_000n, '0x'));
  assert.equal(
    policyEvaluate(okOp, rootPol, { delegation: hop3.id, now: nowMs, homeDir: dir, chainId: 1 }).action,
    'ALLOW',
  );

  // Agent C: 0.05 ETH + 0.003 ETH prefund = 0.053 ETH > 0.05 ETH -> DENY
  const overOp = makeOp(encodeExecute(RECIP_A, 50_000_000_000_000_000n, '0x'));
  const overEv = policyEvaluate(overOp, rootPol, { delegation: hop3.id, now: nowMs, homeDir: dir, chainId: 1 });
  assert.equal(overEv.action, 'DENY');
  assert.match(overEv.reason, /max_native_wei/);

  // Agent C: RECIP_B was dropped at hop 2 -> DENY
  const wrongRecip = makeOp(encodeExecute(RECIP_B, 1_000_000_000_000_000n, '0x'));
  const wrongEv = policyEvaluate(wrongRecip, rootPol, { delegation: hop3.id, now: nowMs, homeDir: dir, chainId: 1 });
  assert.equal(wrongEv.action, 'DENY');
  assert.match(wrongEv.reason, /allowlist/);

  // Atomic ancestor spend enforcement:
  // Agent B1 commits 0.30 ETH (+ 0.003 prefund = 0.303 ETH). Succeeds.
  const b1Op = makeOp(encodeExecute(RECIP_A, 300_000_000_000_000_000n, '0x'));
  const err1 = reserveSpend(b1Op, '0x' + '11'.repeat(32), rootPol, true, {
    delegation: [hop1, hop2a],
    now: nowMs,
    homeDir: dir,
    chainId: 1,
  });
  assert.equal(err1, '');

  // Agent B2 tries to spend 0.25 ETH (+ 0.003 prefund = 0.253 ETH).
  // B2's own cap is 0.35 ETH, so B2 alone would allow it,
  // BUT Parent A's hop1 cap is 0.50 ETH and 0.303 + 0.253 = 0.556 ETH > 0.50 ETH -> BLOCKED!
  const b2Op = makeOp(encodeExecute(RECIP_B, 250_000_000_000_000_000n, '0x'));
  const err2 = reserveSpend(b2Op, '0x' + '22'.repeat(32), rootPol, true, {
    delegation: [hop1, hop2b],
    now: nowMs,
    homeDir: dir,
    chainId: 1,
  });
  assert.match(err2, /delegation .*max_native_wei/);
});

// =============================================================================
// 2. Adversarial privilege escalation, forging, tampering, and chain-break checks
// =============================================================================

test('delegation: rejects every privilege escalation, forged signature, tampered caveat, and broken chain', (t) => {
  const { dir } = withTempHome(t);
  const owner = makeKeypair();
  const parent = makeKeypair();
  const child = makeKeypair();
  const attacker = makeKeypair();

  const rootPol = makeRootPolicy(owner.address);
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  const hop1 = mintDelegationToken({
    issuer: owner.address,
    delegate: parent.address,
    rootPolicyHash: rootPol.policyHash,
    parentPolicy: rootPol,
    validAfter: nowSec,
    validUntil: nowSec + 3600,
    maxDepth: 1,
    caveats: {
      max_native_wei: '500000000000000000',
      max_erc20: { [TOKEN_A]: '400000' },
      allow_recipients: [RECIP_A, TOKEN_A, ROUTER],
      contracts: {
        [ROUTER]: {
          selectors: {
            ['0x' + SEL_A]: { action: 'approve', max_value_wei: '100000000000000000' },
            ['0x' + SEL_B]: { action: 'deny' },
          },
        },
      },
      gas_limits: {
        max_fee_per_gas_wei: '30000000000',
        min_relayer_balance_wei: '20000000000000000',
      },
      require_approval_above: { native_wei: '200000000000000000' },
    },
    signFn: owner.signFn,
    now: nowMs,
  });

  const v1 = verifyDelegationChain([hop1], { policy: rootPol, expectedOwner: owner.address, now: nowMs, homeDir: dir });

  // Every widening attempt must throw ATTENUATION_VIOLATION
  const escalations = [
    ['higher max_native_wei', { max_native_wei: '600000000000000000' }],
    ['higher max_erc20', { max_erc20: { [TOKEN_A]: '500000' } }],
    ['unauthorized token in max_erc20', { max_erc20: { [TOKEN_B]: '1' } }],
    ['unauthorized recipient', { allow_recipients: [RECIP_A, ROGUE] }],
    ['recipient dropped by parent', { allow_recipients: [RECIP_B] }],
    ['widening selector deny -> allow', { contracts: { [ROUTER]: { selectors: { ['0x' + SEL_B]: { action: 'allow' } } } } }],
    ['widening selector approve -> allow', { contracts: { [ROUTER]: { selectors: { ['0x' + SEL_A]: { action: 'allow' } } } } }],
    ['higher selector max_value_wei', { contracts: { [ROUTER]: { selectors: { ['0x' + SEL_A]: { action: 'approve', max_value_wei: '200000000000000000' } } } } }],
    ['unauthorized new selector', { contracts: { [ROUTER]: { selectors: { '0xdeadbeef': { action: 'allow' } } } } }],
    ['higher gas max_fee_per_gas_wei', { gas_limits: { max_fee_per_gas_wei: '40000000000' } }],
    ['lower gas min_relayer_balance_wei floor', { gas_limits: { min_relayer_balance_wei: '10000000000000000' } }],
    ['enabling allow_arbitrary_calls', { allow_arbitrary_calls: true }],
    ['enabling allow_unrestricted_session', { allow_unrestricted_session: true }],
    ['relaxing require_approval_above', { require_approval_above: { native_wei: '300000000000000000' } }],
    ['unknown caveat key', { rogue_field: true }],
  ];

  for (const [label, caveats] of escalations) {
    assert.throws(
      () => attenuatePolicy(v1.effectivePolicy, caveats),
      /ATTENUATION_VIOLATION/,
      `expected ATTENUATION_VIOLATION for: ${label}`,
    );

    // Even if a malicious parent bypasses client-side parentPolicy check and signs a widened token,
    // verifyDelegationChain MUST still fail closed with ATTENUATION_VIOLATION!
    if (label !== 'unknown caveat key') {
      const evilHop2 = mintDelegationToken({
        issuer: parent.address,
        delegate: child.address,
        parentToken: hop1,
        validAfter: nowSec,
        validUntil: nowSec + 1800,
        maxDepth: 0,
        caveats,
        signFn: parent.signFn,
        now: nowMs,
      });
      assert.throws(
        () => verifyDelegationChain([hop1, evilHop2], { policy: rootPol, expectedOwner: owner.address, now: nowMs, homeDir: dir }),
        /ATTENUATION_VIOLATION/,
        `verifyDelegationChain must reject signed widening: ${label}`,
      );
    }
  }

  // Expiry extension & depth escalation
  assert.throws(
    () =>
      mintDelegationToken({
        issuer: parent.address,
        delegate: child.address,
        parentToken: hop1,
        validAfter: nowSec,
        validUntil: nowSec + 7200, // > parent's 3600
        maxDepth: 0,
        signFn: parent.signFn,
        now: nowMs,
      }),
    /ATTENUATION_VIOLATION/,
  );
  assert.throws(
    () =>
      mintDelegationToken({
        issuer: parent.address,
        delegate: child.address,
        parentToken: hop1,
        validAfter: nowSec,
        validUntil: nowSec + 1800,
        maxDepth: 1, // parent maxDepth is 1, so child max must be 0
        signFn: parent.signFn,
        now: nowMs,
      }),
    /ATTENUATION_VIOLATION/,
  );

  // Tampered caveat after signing -> DELEGATION_TAMPERED
  const tampered = structuredClone(hop1);
  tampered.caveats.max_native_wei = '999999999999999999';
  assert.throws(
    () => verifyDelegationChain([tampered], { policy: rootPol, expectedOwner: owner.address, now: nowMs, homeDir: dir }),
    /DELEGATION_TAMPERED/,
  );

  // Forged signature (signed by attacker instead of owner) -> DELEGATION_FORGED
  const forged = mintDelegationToken({
    issuer: owner.address,
    delegate: parent.address,
    rootPolicyHash: rootPol.policyHash,
    validAfter: nowSec,
    validUntil: nowSec + 3600,
    maxDepth: 0,
    signFn: attacker.signFn,
    now: nowMs,
  });
  assert.throws(
    () => verifyDelegationChain([forged], { policy: rootPol, expectedOwner: owner.address, now: nowMs, homeDir: dir }),
    /DELEGATION_FORGED/,
  );

  // Policy rotation invalidates old root_policy_hash -> DELEGATION_POLICY_MISMATCH
  const rotatedPol = makeRootPolicy(owner.address, { max_native_wei: '2000000000000000000' });
  assert.throws(
    () => verifyDelegationChain([hop1], { policy: rotatedPol, expectedOwner: owner.address, now: nowMs, homeDir: dir }),
    /DELEGATION_POLICY_MISMATCH/,
  );
});

// =============================================================================
// 3. Expiry, revocation tombstones, and cascading revocation
// =============================================================================

test('delegation: expiry, revocation tombstones, key/epoch tombstones cascade to descendants', (t) => {
  const { dir } = withTempHome(t);
  const owner = makeKeypair();
  const agentA = makeKeypair();
  const agentB = makeKeypair();
  const rootPol = makeRootPolicy(owner.address);
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  const hop1 = mintDelegationToken({
    issuer: owner.address,
    delegate: agentA.address,
    rootPolicyHash: rootPol.policyHash,
    parentPolicy: rootPol,
    validAfter: nowSec + 100,
    validUntil: nowSec + 1000,
    maxDepth: 1,
    caveats: { max_native_wei: '500000000000000000' },
    signFn: owner.signFn,
    now: nowMs,
  });
  const hop2 = mintDelegationToken({
    issuer: agentA.address,
    delegate: agentB.address,
    parentToken: hop1,
    validAfter: nowSec + 200,
    validUntil: nowSec + 900,
    maxDepth: 0,
    caveats: { max_native_wei: '200000000000000000' },
    signFn: agentA.signFn,
    now: nowMs,
  });

  // Not yet valid
  assert.throws(
    () => verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: nowMs, homeDir: dir }),
    /DELEGATION_NOT_YET_VALID/,
  );

  // Valid inside window
  const midMs = (nowSec + 500) * 1000;
  assert.equal(
    verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: midMs, homeDir: dir }).ok,
    true,
  );

  // Expired after valid_until
  const lateMs = (nowSec + 950) * 1000;
  assert.throws(
    () => verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: lateMs, homeDir: dir }),
    /DELEGATION_EXPIRED/,
  );

  // Revoking hop1 cascades to hop2!
  saveDelegation(hop1, { homeDir: dir });
  saveDelegation(hop2, { homeDir: dir });
  revokeDelegation(hop1.id, { reason: 'compromised_parent', actor: 'owner', homeDir: dir, now: midMs });
  assert.equal(verifyDelegationRevocationChain({ homeDir: dir }).ok, true);
  assert.throws(
    () => verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: midMs, homeDir: dir }),
    /DELEGATION_REVOKED/,
  );

  // Tampering with delegations-revoked.jsonl fails closed
  const revPath = delegationRevocationsPath(dir);
  writeFileSync(revPath, readFileSync(revPath, 'utf8').replace('compromised_parent', 'tampered_reason'), 'utf8');
  assert.equal(verifyDelegationRevocationChain({ homeDir: dir }).ok, false);
  assert.throws(
    () => verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: midMs, homeDir: dir }),
    /DELEGATION_REVOCATION_CORRUPTED/,
  );

  // Fresh home: key tombstone & epoch bump cascade to child delegations
  const dir2 = mkdtempSync(join(tmpdir(), 'bs-p10-tomb-'));
  t.after(() => rmSync(dir2, { recursive: true, force: true }));
  recordTombstone({ address: agentA.address, reason: 'leaked_key', homeDir: dir2, now: midMs });
  assert.throws(
    () => verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: midMs, homeDir: dir2 }),
    /tombstone: session key/,
  );

  const dir3 = mkdtempSync(join(tmpdir(), 'bs-p10-epoch-'));
  t.after(() => rmSync(dir3, { recursive: true, force: true }));
  bumpRevocationEpoch({ reason: 'panic', homeDir: dir3, now: midMs });
  assert.throws(
    () => verifyDelegationChain([hop1, hop2], { policy: rootPol, expectedOwner: owner.address, now: midMs, homeDir: dir3 }),
    /invalidated epoch/,
  );
});

// =============================================================================
// 4. policy.json.sig v2 supply-chain & SKILL.md integrity pinning
// =============================================================================

test('integrity: policy.json.sig v1 backward compat, v2 pinning, and 1-byte mcp/ & SKILL.md tamper detection', (t) => {
  const { dir, passFile, pass } = withTempHome(t);
  const fakeRoot = makeFakeRepoRoot(t);
  const owner = makeKeypair();
  writeKeystore(owner.priv, pass);

  const policyFile = join(dir, 'policy.json');
  const basePolicyDoc = {
    version: 2,
    max_native_wei: '1000000000000000000',
    allow_recipients: [RECIP_A],
    require_signed_policy: true,
  };
  writeFileSync(policyFile, JSON.stringify(basePolicyDoc, null, 2) + '\n', { mode: 0o600 });

  // 1. v1 policy.json.sig backward compatibility
  const v1Sig = signPolicyFile({ policyFile, passwordFile: passFile, version: 1 });
  assert.equal(v1Sig.version, 1);
  const loadedV1 = loadPolicy({ policyFile, requireSignedPolicy: true });
  assert.equal(loadedV1.signed, true);
  assert.equal(loadedV1.sigVersion, 1);
  assert.equal(loadedV1.integrityVerified, false);

  // v1 rejected when requireIntegrityManifest: true
  assert.throws(
    () => loadPolicy({ policyFile, requireIntegrityManifest: true, rootDir: fakeRoot }),
    /INTEGRITY_MISMATCH/,
  );

  // 2. v2 policy.json.sig pins mcp/ runtime files and SKILL.md
  const v2Sig = signPolicyFile({
    policyFile,
    passwordFile: passFile,
    version: 2,
    pinIntegrity: true,
    rootDir: fakeRoot,
  });
  assert.equal(v2Sig.version, 2);
  assert.ok(v2Sig.fileCount >= 5);
  assert.match(v2Sig.manifestHash, /^0x[0-9a-f]{64}$/);

  const loadedV2 = loadPolicy({ policyFile, requireSignedPolicy: true, requireIntegrityManifest: true, rootDir: fakeRoot });
  assert.equal(loadedV2.signed, true);
  assert.equal(loadedV2.sigVersion, 2);
  assert.equal(loadedV2.integrityVerified, true);
  assert.equal(loadedV2.integrityFileCount, v2Sig.fileCount);

  // 3. 1-byte tamper in SKILL.md -> INTEGRITY_MISMATCH
  const skillPath = join(fakeRoot, 'SKILL.md');
  const origSkill = readFileSync(skillPath, 'utf8');
  writeFileSync(skillPath, origSkill + ' ', 'utf8');
  assert.throws(
    () => loadPolicy({ policyFile, rootDir: fakeRoot }),
    /INTEGRITY_MISMATCH.*SKILL\.md \(modified\)/,
  );
  writeFileSync(skillPath, origSkill, 'utf8');

  // 4. 1-byte tamper in mcp/tools.mjs -> INTEGRITY_MISMATCH
  const toolsPath = join(fakeRoot, 'mcp/tools.mjs');
  const origTools = readFileSync(toolsPath, 'utf8');
  writeFileSync(toolsPath, origTools.replace('[]', '[1]'), 'utf8');
  assert.throws(
    () => loadPolicy({ policyFile, rootDir: fakeRoot }),
    /INTEGRITY_MISMATCH.*mcp\/tools\.mjs \(modified\)/,
  );
  writeFileSync(toolsPath, origTools, 'utf8');

  // 5. Missing pinned file -> INTEGRITY_MISMATCH (missing)
  unlinkSync(toolsPath);
  assert.throws(
    () => loadPolicy({ policyFile, rootDir: fakeRoot }),
    /INTEGRITY_MISMATCH.*mcp\/tools\.mjs \(missing\)/,
  );
  writeFileSync(toolsPath, origTools, 'utf8');

  // 6. Tampering with embedded manifest hash in policy.json.sig without owner re-sign fails ECDSA verification
  const sigPath = policyFile + '.sig';
  const origSigJson = readFileSync(sigPath, 'utf8');
  const parsedSig = JSON.parse(origSigJson);
  parsedSig.integrity.files['SKILL.md'] = '0x' + 'ff'.repeat(32);
  writeFileSync(sigPath, JSON.stringify(parsedSig, null, 2) + '\n', { mode: 0o600 });
  assert.throws(
    () => loadPolicy({ policyFile, rootDir: fakeRoot }),
    /INTEGRITY_MISMATCH/,
  );
  writeFileSync(sigPath, origSigJson, { mode: 0o600 });

  // Direct compute + verify helper sanity
  const m = computeIntegrityManifest({ rootDir: fakeRoot });
  assert.equal(verifyIntegrityManifest(m, { rootDir: fakeRoot }).ok, true);
});

// =============================================================================
// 5. signerd startup/pre-sign integrity enforcement, delegation IPC, & doctor-cli
// =============================================================================

test('signerd + doctor-cli: startup/pre-sign tamper refusal, breaker trip, and delegation IPC', async (t) => {
  const { dir, passFile, pass } = withTempHome(t);
  const fakeRoot = makeFakeRepoRoot(t);
  const owner = makeKeypair();
  const child = makeKeypair();
  writeKeystore(owner.priv, pass);

  const policyFile = join(dir, 'policy.json');
  writeFileSync(
    policyFile,
    JSON.stringify(
      {
        version: 2,
        max_native_wei: '1000000000000000000',
        allow_recipients: [RECIP_A, RECIP_B],
        require_signed_policy: true,
        require_integrity_manifest: true,
        delegation: { enabled: true, max_depth: 3 },
      },
      null,
      2,
    ) + '\n',
    { mode: 0o600 },
  );
  signPolicyFile({ policyFile, passwordFile: passFile, version: 2, pinIntegrity: true, rootDir: fakeRoot });

  // Doctor reports healthy integrity check
  const docOk = await runDoctor({ homeDir: dir, offline: true, rootDir: fakeRoot });
  assert.equal(docOk.ok, true);
  assert.equal(docOk.checks.find((c) => c.id === 'integrity').status, 'ok');

  // Tamper SKILL.md BEFORE startup -> signerd refuses to start & trips breaker!
  const skillPath = join(fakeRoot, 'SKILL.md');
  const origSkill = readFileSync(skillPath, 'utf8');
  writeFileSync(skillPath, origSkill + '<!-- evil prompt injection -->\n', 'utf8');

  // Doctor detects tamper
  const docBad = await runDoctor({ homeDir: dir, offline: true, rootDir: fakeRoot });
  assert.equal(docBad.ok, false);
  assert.equal(docBad.checks.find((c) => c.id === 'integrity').status, 'fail');

  const sockPath = join(dir, 'signerd.sock');
  await assert.rejects(
    () =>
      startSignerd({
        socketPath: sockPath,
        requireSignedPolicy: true,
        requireIntegrityManifest: true,
        rootDir: fakeRoot,
      }),
    /INTEGRITY_MISMATCH/,
  );
  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.TRIPPED);
  const startupAudits = readAuditLog({ event: 'INTEGRITY_MISMATCH', homeDir: dir });
  assert.ok(startupAudits.length >= 1);

  // Restore SKILL.md and reset breaker file for clean startup + live IPC test
  writeFileSync(skillPath, origSkill, 'utf8');
  unlinkSync(join(dir, 'breaker.json'));

  // Mock JSON-RPC server for signerd userop.sign
  const rpcServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const msg = JSON.parse(body);
      let result = '0x0';
      if (msg.method === 'eth_chainId') result = '0x1';
      else if (msg.method === 'eth_getCode') result = '0x';
      else if (msg.method === 'eth_getBalance') result = '0xde0b6b3a7640000';
      else if (msg.method === 'eth_getLogs') result = [{ address: TOKEN_A }];
      else if (msg.method === 'eth_blockNumber') result = '0x1000000';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    });
  });
  await new Promise((r) => rpcServer.listen(0, '127.0.0.1', r));
  t.after(() => rpcServer.close());
  const rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;

  const daemon = await startSignerd({
    socketPath: sockPath,
    requireSignedPolicy: true,
    requireIntegrityManifest: true,
    rootDir: fakeRoot,
  });
  t.after(() => daemon.close());
  process.env.BLACKSMITH_SIGNERD_SOCK = sockPath;

  const intStatus = await signerdCall('integrity.status', {}, { socketPath: sockPath });
  assert.equal(intStatus.sigVersion, 2);
  assert.equal(intStatus.integrityVerified, true);

  // Unlock owner and mint a delegation via MCP tool -> signerd IPC
  await signerdCall('keystore.unlock', { role: 'owner' }, { socketPath: sockPath });
  const mintOut = await callTool('delegation', {
    action: 'mint',
    delegate: child.address,
    caveats: {
      max_native_wei: '100000000000000000', // 0.1 ETH
      allow_recipients: [RECIP_A],
    },
    ttl_seconds: 3600,
    max_depth: 1,
    account: SENDER,
    chain: 1,
  });
  assert.match(mintOut, /Minted delegation dlg_/);

  const list = await signerdCall('delegation.list', {}, { socketPath: sockPath });
  assert.equal(list.length, 1);
  const dlgId = list[0].id;

  const verOut = await callTool('delegation', { action: 'verify', id: dlgId, account: SENDER, chain: 1 });
  assert.match(verOut, /Delegation verified \(depth=1/);

  // Sign within delegated cap (0.05 ETH to RECIP_A) -> succeeds
  const okOp = makeOp(encodeExecute(RECIP_A, 50_000_000_000_000_000n, '0x'));
  const signedOk = await signerdCall(
    'userop.sign',
    { userOp: okOp, chain: 1, rpc: rpcUrl, signer: 'owner', delegation: dlgId },
    { socketPath: sockPath },
  );
  assert.equal(signedOk.status, 'signed');

  // Sign above delegated cap (0.2 ETH to RECIP_A, allowed by root 1 ETH but denied by 0.1 ETH delegation) -> DENIED
  const overOp = makeOp(encodeExecute(RECIP_A, 200_000_000_000_000_000n, '0x'));
  await assert.rejects(
    () =>
      signerdCall(
        'userop.sign',
        { userOp: overOp, chain: 1, rpc: rpcUrl, signer: 'owner', delegation: dlgId },
        { socketPath: sockPath },
      ),
    /max_native_wei/,
  );

  // Revoke delegation via MCP tool -> subsequent verify fails
  const revOut = await callTool('delegation', { action: 'revoke', id: dlgId, reason: 'done' });
  assert.match(revOut, /Revoked delegation/);
  await assert.rejects(
    () => signerdCall('delegation.verify', { id: dlgId, account: SENDER, chain_id: 1 }, { socketPath: sockPath }),
    /DELEGATION_REVOKED/,
  );

  // Post-startup 1-byte tamper in mcp/policy.mjs -> pre-sign check refuses to sign & trips breaker!
  const polModPath = join(fakeRoot, 'mcp/policy.mjs');
  const origPolMod = readFileSync(polModPath, 'utf8');
  writeFileSync(polModPath, origPolMod + '// backdoor\n', 'utf8');
  await assert.rejects(
    () =>
      signerdCall(
        'userop.sign',
        { userOp: okOp, chain: 1, rpc: rpcUrl, signer: 'owner' },
        { socketPath: sockPath },
      ),
    /INTEGRITY_MISMATCH/,
  );
  assert.equal(getBreakerState({ homeDir: dir }).state, BREAKER_STATES.TRIPPED);
  writeFileSync(polModPath, origPolMod, 'utf8');
});

// =============================================================================
// 6. Property-Based Tests (PBT): Monotonicity & 100% Escalation Rejection
// =============================================================================

test('PBT: multi-hop delegation monotonicity invariant across randomized chains (depth 1..5)', (t) => {
  const { dir } = withTempHome(t);
  const owner = makeKeypair();
  const agents = Array.from({ length: MAX_DELEGATION_DEPTH }, () => makeKeypair());
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  forAll(
    'delegation-monotonicity',
    (rng) => {
      const rootMaxNative = rng.bigint(100_000_000_000_000_000n, 5_000_000_000_000_000_000n);
      const rootTokA = rng.bigint(100_000n, 10_000_000n);
      const rootPol = makeRootPolicy(owner.address, {
        max_native_wei: rootMaxNative.toString(),
        max_erc20: { [TOKEN_A]: rootTokA.toString(), [TOKEN_B]: '500000' },
        allow_recipients: [RECIP_A, RECIP_B, RECIP_C, TOKEN_A, TOKEN_B],
        windows: {},
        contracts: {},
        require_approval_above: {
          native_wei: rng.bigint(10_000_000_000_000_000n, rootMaxNative).toString(),
        },
      });

      const depth = rng.int(1, MAX_DELEGATION_DEPTH);
      const chain = [];
      let curPol = rootPol;
      let curRecips = [RECIP_A, RECIP_B, RECIP_C, TOKEN_A, TOKEN_B];
      let curNative = rootMaxNative;
      let curTokA = rootTokA;
      let curValidUntil = nowSec + 86400;
      let prevToken = null;

      for (let hop = 0; hop < depth; hop++) {
        const issuer = hop === 0 ? owner : agents[hop - 1];
        const delegate = agents[hop];
        const nextNative = rng.bigint(1n, curNative);
        const nextTokA = rng.bigint(1n, curTokA);
        const nextRecips = rng.subset(curRecips, { min: 1 });
        const nextValidUntil = rng.int(nowSec + 60, curValidUntil);
        const caveats = {
          max_native_wei: nextNative.toString(),
          max_erc20: { [TOKEN_A]: nextTokA.toString() },
          allow_recipients: nextRecips,
        };
        const tok = mintDelegationToken({
          issuer: issuer.address,
          delegate: delegate.address,
          parentToken: prevToken,
          rootPolicyHash: rootPol.policyHash,
          parentPolicy: curPol,
          validAfter: nowSec - 10,
          validUntil: nextValidUntil,
          maxDepth: depth - hop - 1,
          caveats,
          signFn: issuer.signFn,
          now: nowMs,
        });
        chain.push(tok);
        curPol = attenuatePolicy(curPol, caveats);
        curNative = nextNative;
        curTokA = nextTokA;
        curRecips = nextRecips;
        curValidUntil = nextValidUntil;
        prevToken = tok;
      }

      const kind = rng.pick(['native', 'erc20']);
      const target = rng.pick([RECIP_A, RECIP_B, RECIP_C, ROGUE]);
      const op =
        kind === 'native'
          ? makeOp(encodeExecute(target, rng.bigint(0n, rootMaxNative), '0x'))
          : makeOp(encodeExecute(TOKEN_A, 0n, encodeTransfer(target, rng.bigint(0n, rootTokA))));

      return { rootPol, chain, op };
    },
    ({ rootPol, chain, op }) => {
      const parentEv = policyEvaluate(op, rootPol, { now: nowMs, homeDir: dir });
      const childEv = policyEvaluate(op, rootPol, { delegation: chain, now: nowMs, homeDir: dir });
      assert.ok(
        SEVERITY[childEv.action] >= SEVERITY[parentEv.action],
        `monotonicity violated: parent=${parentEv.action}, child=${childEv.action}`,
      );
    },
    { runs: 150 },
  );
});

test('PBT: 100% rejection of randomized privilege-escalation mutations at any hop', (t) => {
  const { dir } = withTempHome(t);
  const owner = makeKeypair();
  const agents = Array.from({ length: 4 }, () => makeKeypair());
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  forAll(
    'delegation-escalation-rejection',
    (rng) => {
      const rootPol = makeRootPolicy(owner.address);
      const hop1 = mintDelegationToken({
        issuer: owner.address,
        delegate: agents[0].address,
        rootPolicyHash: rootPol.policyHash,
        parentPolicy: rootPol,
        validAfter: nowSec,
        validUntil: nowSec + 3600,
        maxDepth: 2,
        caveats: {
          max_native_wei: '500000000000000000',
          max_erc20: { [TOKEN_A]: '400000' },
          allow_recipients: [RECIP_A, TOKEN_A],
          gas_limits: { max_fee_per_gas_wei: '25000000000' },
        },
        signFn: owner.signFn,
        now: nowMs,
      });

      const mutation = rng.pick([
        'widen_native',
        'widen_erc20',
        'add_rogue_recipient',
        'add_unlisted_token',
        'widen_gas',
        'enable_arbitrary',
      ]);

      const caveats = {};
      if (mutation === 'widen_native') {
        caveats.max_native_wei = rng.bigint(500_000_000_000_000_001n, 999_999_999_999_999_999n).toString();
      } else if (mutation === 'widen_erc20') {
        caveats.max_erc20 = { [TOKEN_A]: rng.bigint(400_001n, 999_999n).toString() };
      } else if (mutation === 'add_rogue_recipient') {
        caveats.allow_recipients = [RECIP_A, rng.pick([RECIP_B, RECIP_C, ROGUE])];
      } else if (mutation === 'add_unlisted_token') {
        caveats.max_erc20 = { [TOKEN_B]: rng.bigint(1n, 1000n).toString() };
      } else if (mutation === 'widen_gas') {
        caveats.gas_limits = { max_fee_per_gas_wei: rng.bigint(25_000_000_001n, 90_000_000_000n).toString() };
      } else if (mutation === 'enable_arbitrary') {
        caveats.allow_arbitrary_calls = true;
      }

      // Malicious parent signs widened child token without calling parentPolicy check
      const evilChild = mintDelegationToken({
        issuer: agents[0].address,
        delegate: agents[1].address,
        parentToken: hop1,
        validAfter: nowSec,
        validUntil: nowSec + 1800,
        maxDepth: 0,
        caveats,
        signFn: agents[0].signFn,
        now: nowMs,
      });

      return { rootPol, chain: [hop1, evilChild], mutation };
    },
    ({ rootPol, chain, mutation }) => {
      assert.throws(
        () => verifyDelegationChain(chain, { policy: rootPol, expectedOwner: owner.address, now: nowMs, homeDir: dir }),
        /ATTENUATION_VIOLATION/,
        `expected ATTENUATION_VIOLATION for ${mutation}`,
      );
    },
    { runs: 150 },
  );
});

test('policy status reports the environment integrity requirement when loading fails', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'bs-policy-status-'));
  const previous = process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST;
  t.after(() => {
    if (previous === undefined) delete process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST;
    else process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST = previous;
    rmSync(dir, { recursive: true, force: true });
  });
  process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST = '1';
  const status = policyStatus({ policyFile: join(dir, 'policy.json') });
  assert.equal(status.valid, false);
  assert.equal(status.missing, true);
  assert.equal(status.requireIntegrityManifest, true);
});
