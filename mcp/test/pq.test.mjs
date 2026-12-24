import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { callTool } from '../tools.mjs';
import { loadPolicy, pqDeliveryPolicyCheck } from '../policy.mjs';
import { VAULT_SELECTORS } from '../../pq-protocol/abi.mjs';
import { PROTOCOL_VERSION, SIZES } from '../../pq-protocol/constants.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../../pq-protocol/manifest.mjs';
import { ETHEREUM_L1_GENESIS_HASH } from '../../pq-protocol/evidence.mjs';
import { bytesToHex, computeOperationId, encodeOperation, hexToBytes } from '../../pq-protocol/codec.mjs';
import { keccak256 } from '../../onchain-ui/keccak.mjs';

const VAULT = '0x1111111111111111111111111111111111111111';
const VERIFIER = '0x2222222222222222222222222222222222222222';
const RECIPIENT = '0xd8da6bf26964af9d7eed9e03e53415d37aa96045';
const OTHER_RECIP = '0x3333333333333333333333333333333333333333';
const PK_D = '0x' + 'aa'.repeat(32);
const PK_R = '0x' + 'bb'.repeat(32);
const PK_D2 = '0x' + 'cc'.repeat(32);
const PK_R2 = '0x' + 'dd'.repeat(32);
const DUMMY_SIG = '0x' + '42'.repeat(SIZES.SIG_LEN);
const H_LATEST = '0x' + '11'.repeat(32);
const H_FIN = '0x' + '22'.repeat(32);
const MOCK_CODE = '0x60806040';
const MOCK_CODE_HASH = keccak256(hexToBytes(MOCK_CODE));

const word32 = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr32 = (a) => a.replace(/^0x/i, '').toLowerCase().padStart(64, '0');

function makeSignedPayEnvelope(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  const opBytes = encodeOperation({
    opKind: 1,
    chainId: 1n,
    vault: overrides.vault || VAULT,
    profileId: FIRST_RELEASE_PROFILE_ID,
    keyEpoch: 1n,
    sequence: 0n,
    validFrom: BigInt(now - 10),
    validUntil: BigInt(now + 600),
    legs: overrides.legs || [{ recipient: RECIPIENT, amount: 10n ** 17n }],
  });
  return {
    version: PROTOCOL_VERSION,
    operationId: computeOperationId(opBytes),
    opHex: bytesToHex(opBytes),
    signatures: [DUMMY_SIG],
  };
}

function makeRpcStub({ stale = false, chainId = '0x1', deployed = true, callRevert = false, estGas = '0x186a00' } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const ts = stale ? now - 600 : now - 5;
  return async (_url, init) => {
    const body = JSON.parse(init.body);
    const { method, params } = body;
    let result;
    let error;
    if (method === 'eth_chainId') result = chainId;
    else if (method === 'eth_getBlockByNumber' && params[0] === '0x0') {
      result = { number: '0x0', hash: ETHEREUM_L1_GENESIS_HASH };
    } else if (method === 'eth_getBlockByNumber' && params[0] === 'latest') {
      result = {
        number: '0x100',
        hash: H_LATEST,
        timestamp: '0x' + ts.toString(16),
        baseFeePerGas: '0x3b9aca00',
      };
    } else if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
      result = { number: '0xe0', hash: H_FIN, timestamp: '0x' + (ts - 384).toString(16) };
    } else if (method === 'eth_getCode') {
      result = deployed ? MOCK_CODE : '0x';
    } else if (method === 'eth_getBalance') {
      result = '0x' + (5n * 10n ** 18n).toString(16);
    } else if (method === 'eth_call') {
      const sel = (params[0].data || '').slice(0, 10);
      if (sel === VAULT_SELECTORS.vaultState) {
        result =
          '0x' +
          PK_D.slice(2) +
          PK_R.slice(2) +
          word32(1) +
          word32(0) +
          word32(0) +
          word32(0) +
          word32(0);
      } else if (sel === VAULT_SELECTORS.pendingRecovery) {
        result = '0x' + word32(0).repeat(8);
      } else if (sel === VAULT_SELECTORS.verifier) {
        result = '0x' + addr32(VERIFIER);
      } else if (sel === VAULT_SELECTORS.profileId) {
        result = FIRST_RELEASE_PROFILE_ID;
      } else if (callRevert) {
        error = { code: -32000, message: 'execution reverted: InvalidSignature' };
      } else {
        result = '0x';
      }
    } else if (method === 'eth_estimateGas') {
      result = estGas;
    } else if (method === 'eth_getLogs') {
      result = [];
    } else {
      error = { code: -32601, message: 'unexpected ' + method };
    }
    return {
      ok: true,
      text: async () => JSON.stringify(error ? { jsonrpc: '2.0', id: 1, error } : { jsonrpc: '2.0', id: 1, result }),
    };
  };
}

test('pq_draft_intent and pq_explain_envelope round-trip PAY and ROTATE with BKVPK001 possession proofs', async () => {
  await assert.rejects(() => callTool('pq_draft_intent', {
    op_kind: 'PAY', vault: VAULT, key_epoch: 1, sequence: 0,
    legs: [{ recipient: RECIPIENT, amount_wei: Number.MAX_SAFE_INTEGER + 1 }],
  }), /safe integer/);
  const draftedPay = JSON.parse(
    await callTool('pq_draft_intent', {
      op_kind: 'PAY',
      vault: VAULT,
      key_epoch: 1,
      sequence: 0,
      legs: [{ recipient: RECIPIENT, amount_eth: '0.25' }],
    })
  );
  assert.equal(draftedPay.intent.version, PROTOCOL_VERSION);
  assert.equal(draftedPay.requiredSignatures, 1);
  assert.equal(draftedPay.possessionMessages.length, 0);
  assert.match(draftedPay.handoff, /never holds, unlocks, or signs/i);

  await assert.rejects(
    () => callTool('pq_explain_envelope', { intent: ' '.repeat(8192) + JSON.stringify(draftedPay.intent) }),
    /transport size cap/
  );
  const explained = await callTool('pq_explain_envelope', { intent: draftedPay.intent });
  assert.match(explained, /BKVLT001 PAY \(Unsigned\)/);
  assert.match(explained, /0\.25 ETH/);
  assert.match(explained, new RegExp(RECIPIENT, 'i'));

  const draftedRotate = JSON.parse(
    await callTool('pq_draft_intent', {
      op_kind: 'ROTATE',
      vault: VAULT,
      key_epoch: 1,
      sequence: 0,
      change_mask: 3,
      new_daily_pk: PK_D2,
      new_recovery_pk: PK_R2,
    })
  );
  assert.equal(draftedRotate.requiredSignatures, 4);
  assert.equal(draftedRotate.possessionMessages.length, 2);
  assert.ok(draftedRotate.possessionMessages[0].messageHex.startsWith('0x424b56504b30303101'));
  assert.ok(draftedRotate.possessionMessages[1].messageHex.startsWith('0x424b56504b30303102'));
});

test('pq_inspect_vault, pq_simulate_envelope, and pq_deliver_envelope dry-run on recorded Verified L1 RPC', async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = makeRpcStub();
  try {
    // Default pinned expectedCodeHash mismatches mock bytecode -> Disputed (fail-closed)
    const disputedDefault = await callTool('pq_inspect_vault', {
      vault: VAULT,
      rpc: 'http://127.0.0.1:18545',
    });
    assert.match(disputedDefault, /chain evidence: \*\*Disputed\*\*/);
    assert.match(disputedDefault, /claim withheld/);

    // Explicit matching expected_code_hash + exclusive RPC + L1 genesis -> Verified
    const inspected = await callTool('pq_inspect_vault', {
      vault: VAULT,
      rpc: 'http://127.0.0.1:18545',
      expected_code_hash: MOCK_CODE_HASH,
    });
    assert.match(inspected, /chain evidence: \*\*Verified\*\*/);
    assert.match(inspected, /balance: 5 ETH/);
    assert.match(inspected, /independently verifies post-quantum authorization/);

    const env = makeSignedPayEnvelope();
    const explainedSigned = await callTool('pq_explain_envelope', { envelope: env });
    assert.match(explainedSigned, /SignedEnvelope, 1 sig/);
    assert.match(explainedSigned, /PQVault\.pay/);
    assert.match(explainedSigned, /EIP-7623 calldata floor/);

    const sim = await callTool('pq_simulate_envelope', {
      envelope: env,
      rpc: 'http://127.0.0.1:18545',
      expected_code_hash: MOCK_CODE_HASH,
    });
    assert.match(sim, /Simulation OK for PAY/);
    assert.match(sim, /dry-run recorded/);

    const dryDeliver = await callTool('pq_deliver_envelope', {
      envelope: env,
      rpc: 'http://127.0.0.1:18545',
      expected_code_hash: MOCK_CODE_HASH,
    });
    assert.match(dryDeliver, /Dry-run delivery OK \(not broadcast/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('PQ MCP tools reject secrets in tool args, unsigned envelopes, stale/degraded evidence, and policy violations', async () => {
  // Secret injection refusal
  await assert.rejects(
    () =>
      callTool('pq_draft_intent', {
        op_kind: 'VOID',
        vault: VAULT,
        key_epoch: 0,
        sequence: 0,
        pq_secret: '0xdeadbeef',
      }),
    /strictly non-custodial/i
  );

  // Unsigned intent passed to pq_simulate_envelope is refused
  const realFetch = globalThis.fetch;
  globalThis.fetch = makeRpcStub();
  try {
    await assert.rejects(
      () =>
        callTool('pq_simulate_envelope', {
          envelope: { ...makeSignedPayEnvelope(), signatures: [] },
          rpc: 'http://127.0.0.1:18545',
        }),
      /requires exactly 1 signature/i
    );
  } finally {
    globalThis.fetch = realFetch;
  }

  // Degraded (stale) L1 evidence refuses simulation and delivery
  globalThis.fetch = makeRpcStub({ stale: true });
  try {
    const env = makeSignedPayEnvelope();
    await assert.rejects(
      () =>
        callTool('pq_simulate_envelope', {
          envelope: env,
          rpc: 'http://127.0.0.1:18545',
          expected_code_hash: MOCK_CODE_HASH,
        }),
      /chain evidence is Degraded/i
    );
    await assert.rejects(
      () =>
        callTool('pq_deliver_envelope', {
          envelope: env,
          rpc: 'http://127.0.0.1:18545',
          expected_code_hash: MOCK_CODE_HASH,
          live: false,
        }),
      /chain evidence is Degraded/i
    );
  } finally {
    globalThis.fetch = realFetch;
  }

  // Policy rejection checks (disabled by default, allowlist, outer gas cap)
  const dir = mkdtempSync(join(tmpdir(), 'bs-pq-pol-'));
  const oldPol = process.env.BLACKSMITH_POLICY;
  try {
    const polFile = join(dir, 'policy.json');
    process.env.BLACKSMITH_POLICY = polFile;
    writeFileSync(
      polFile,
      JSON.stringify({
        max_native_wei: '1000',
        allow_recipients: [RECIPIENT],
        pq_delivery: {
          enabled: false,
          allow_vaults: [VAULT],
          allow_recipients: [RECIPIENT],
          allow_ops: ['PAY'],
          max_outer_gas_wei: '50000000000000000',
        },
      })
    );
    const env = {
      ...makeSignedPayEnvelope(),
      decoded: { opKind: 1, vault: VAULT, legs: [{ recipient: RECIPIENT, amount: 1n }] },
    };
    assert.match(pqDeliveryPolicyCheck(env, 1000n, loadPolicy()), /pq_delivery is disabled/);

    writeFileSync(
      polFile,
      JSON.stringify({
        max_native_wei: '1000',
        allow_recipients: [RECIPIENT],
        pq_delivery: {
          enabled: true,
          allow_vaults: [VAULT],
          allow_recipients: [RECIPIENT],
          allow_ops: ['PAY'],
          max_outer_gas_wei: '100000',
        },
      })
    );
    const pol = loadPolicy();
    assert.equal(pqDeliveryPolicyCheck(env, 50000n, pol), '');
    assert.match(pqDeliveryPolicyCheck(env, 200000n, pol), /exceeds pq_delivery\.max_outer_gas_wei/);

    const badRecip = {
      ...env,
      decoded: { opKind: 1, vault: VAULT, legs: [{ recipient: OTHER_RECIP, amount: 1n }] },
    };
    assert.match(pqDeliveryPolicyCheck(badRecip, 50000n, pol), /not in pq_delivery\.allow_recipients/);

    // Live delivery via pq_deliver_envelope fails closed when policy disables it or outer gas exceeds cap
    globalThis.fetch = makeRpcStub();
    await assert.rejects(
      () =>
        callTool('pq_deliver_envelope', {
          envelope: makeSignedPayEnvelope(),
          rpc: 'http://127.0.0.1:18545',
          expected_code_hash: MOCK_CODE_HASH,
          live: true,
        }),
      /exceeds pq_delivery\.max_outer_gas_wei/
    );
  } finally {
    globalThis.fetch = realFetch;
    if (oldPol === undefined) delete process.env.BLACKSMITH_POLICY;
    else process.env.BLACKSMITH_POLICY = oldPol;
  }
});
