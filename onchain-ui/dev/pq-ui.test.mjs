import test from 'node:test';
import assert from 'node:assert/strict';
import { KERNEL_IMPL, KERNEL_IMPL_V21 } from '../kernel.mjs';
import { EVIDENCE_STATE } from '../../pq-protocol/evidence.mjs';
import { PROTOCOL_VERSION, SIZES } from '../../pq-protocol/constants.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../../pq-protocol/manifest.mjs';
import { bytesToHex, computeOperationId, encodeOperation } from '../../pq-protocol/codec.mjs';
import {
  normalizeLocalSignerUrl,
  parseSignedEnvelopeText,
  handoffToSignerDaemon,
  pingSignerDaemon,
} from '../pq-bridge.mjs';
import { planV1Migration } from '../pq-migrate.mjs';

const LEGACY_AA = '0x1111111111111111111111111111111111111111';
const DEST_VAULT = '0x2222222222222222222222222222222222222222';
const RECIP = '0xd8da6bf26964af9d7eed9e03e53415d37aa96045';
const DUMMY_SIG = '0x' + '55'.repeat(SIZES.SIG_LEN);

test('pq-bridge restricts signer daemon to localhost and validates correlationId + SignedEnvelope', async () => {
  assert.equal(normalizeLocalSignerUrl('http://127.0.0.1:47919/'), 'http://127.0.0.1:47919');
  assert.equal(normalizeLocalSignerUrl('http://localhost:47919'), 'http://localhost:47919');
  assert.throws(() => normalizeLocalSignerUrl('https://evil.example/sign'), /localhost/);

  const now = Math.floor(Date.now() / 1000);
  const opBytes = encodeOperation({
    opKind: 1,
    chainId: 1n,
    vault: DEST_VAULT,
    profileId: FIRST_RELEASE_PROFILE_ID,
    keyEpoch: 0n,
    sequence: 0n,
    validFrom: BigInt(now),
    validUntil: BigInt(now + 900),
    legs: [{ recipient: RECIP, amount: 10n ** 16n }],
  });
  const opHex = bytesToHex(opBytes);
  const operationId = computeOperationId(opBytes);
  const envelope = { version: PROTOCOL_VERSION, operationId, opHex, signatures: [DUMMY_SIG] };

  const parsed = parseSignedEnvelopeText(JSON.stringify(envelope));
  assert.equal(parsed.operationId, operationId);
  assert.equal(parsed.signatures.length, 1);

  // Mock localhost signer daemon handoff with Bearer auth, SignRequest {intent}, and correlationId checks
  const realFetch = globalThis.fetch;
  try {
    await assert.rejects(
      () =>
        handoffToSignerDaemon('http://127.0.0.1:47919', {
          version: PROTOCOL_VERSION,
          operationId,
          opHex,
          createdAt: now,
        }),
      /Bearer token/i
    );

    globalThis.fetch = async (_url, init) => {
      assert.equal(init.headers.Authorization, 'Bearer test-session-token-1234567890abcdef');
      const req = JSON.parse(init.body);
      assert.ok(req.intent && req.intent.opHex === opHex, 'SignRequest must wrap UnsignedIntent in intent field');
      assert.equal(typeof req.expiresAt, 'number');
      return {
        ok: true,
        text: async () => JSON.stringify({ correlationId: req.correlationId, envelope }),
      };
    };
    const signed = await handoffToSignerDaemon(
      'http://127.0.0.1:47919',
      {
        version: PROTOCOL_VERSION,
        operationId,
        opHex,
        createdAt: now,
      },
      { bearerToken: 'test-session-token-1234567890abcdef' }
    );
    assert.equal(signed.operationId, operationId);

    globalThis.fetch = async () => ({
      ok: true,
      text: async () => JSON.stringify({ correlationId: 'wrong-id', envelope }),
    });
    await assert.rejects(
      () =>
        handoffToSignerDaemon(
          'http://127.0.0.1:47919',
          {
            version: PROTOCOL_VERSION,
            operationId,
            opHex,
            createdAt: now,
          },
          { bearerToken: 'test-session-token-1234567890abcdef' }
        ),
      /correlationId mismatch/
    );

    // 401 Unauthorized, 403 Forbidden, invalid JSON, network failure, and timeout give actionable errors
    globalThis.fetch = async () => ({ ok: false, status: 401, text: async () => 'unauthorized' });
    await assert.rejects(
      () =>
        handoffToSignerDaemon(
          'http://127.0.0.1:47919',
          { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now },
          { bearerToken: 'bad-token' }
        ),
      /401 Unauthorized/
    );

    globalThis.fetch = async () => ({ ok: false, status: 403, text: async () => 'forbidden' });
    await assert.rejects(
      () =>
        handoffToSignerDaemon(
          'http://127.0.0.1:47919',
          { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now },
          { bearerToken: 'tok' }
        ),
      /403 Forbidden/
    );

    globalThis.fetch = async () => ({ ok: true, text: async () => '<html>not json</html>' });
    await assert.rejects(
      () =>
        handoffToSignerDaemon(
          'http://127.0.0.1:47919',
          { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now },
          { bearerToken: 'tok' }
        ),
      /invalid JSON/
    );

    globalThis.fetch = async () => {
      throw new TypeError('Failed to fetch');
    };
    const pingNet = await pingSignerDaemon('http://127.0.0.1:47919', { bearerToken: 'tok', timeoutMs: 500 });
    assert.equal(pingNet.ok, false);
    assert.equal(pingNet.reason, 'network');
    await assert.rejects(
      () =>
        handoffToSignerDaemon(
          'http://127.0.0.1:47919',
          { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now },
          { bearerToken: 'tok' }
        ),
      /not reachable/
    );

    globalThis.fetch = (_url, init) =>
      new Promise((_res, rej) => {
        init.signal.addEventListener('abort', () => rej(new Error('aborted')));
      });
    const pingTo = await pingSignerDaemon('http://127.0.0.1:47919', { bearerToken: 'tok', timeoutMs: 25 });
    assert.equal(pingTo.ok, false);
    assert.equal(pingTo.reason, 'timeout');
    await assert.rejects(
      () =>
        handoffToSignerDaemon(
          'http://127.0.0.1:47919',
          { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now },
          { bearerToken: 'tok', timeoutMs: 25 }
        ),
      /timed out/
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('planV1Migration enforces L1 + Verified gate, 0.2.1 single-leg vs 0.2.4 batch, and crash-resume', () => {
  const prefund = 10n ** 15n;

  // Rejects Base chain
  const onBase = planV1Migration({
    chainId: 8453,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 5n * 10n ** 16n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    prefundWei: prefund,
  });
  assert.equal(onBase.ok, false);

  // Rejects Degraded chain evidence
  const degraded = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 5n * 10n ** 16n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.DEGRADED,
    prefundWei: prefund,
  });
  assert.equal(degraded.ok, false);

  // Kernel 0.2.1: single-leg only (deposit first, ETH sweep last)
  const v21 = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL_V21,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 5n * 10n ** 16n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    prefundWei: prefund,
  });
  assert.equal(v21.ok, true);
  assert.equal(v21.canBatch, false);
  assert.equal(v21.steps.length, 2);
  assert.equal(v21.steps[0].id, 'deposit');
  assert.equal(v21.steps[1].id, 'eth');
  assert.equal(v21.nextStep.id, 'deposit');

  // Crash-resume on 0.2.1 after deposit confirmed -> next step is ETH sweep
  const v21Resume = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL_V21,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 5n * 10n ** 16n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    prefundWei: prefund,
    existingJournal: { steps: { deposit: { status: 'confirmed', txHash: '0x' + 'aa'.repeat(32) } } },
  });
  assert.equal(v21Resume.ok, true);
  assert.equal(v21Resume.nextStep.id, 'eth');

  // Kernel 0.2.4: batch-capable (optional test transfer + batch deposit-first then ETH)
  const v24 = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 5n * 10n ** 16n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    prefundWei: prefund,
    testTransferWei: 10n ** 15n,
  });
  assert.equal(v24.ok, true);
  assert.equal(v24.canBatch, true);
  assert.equal(v24.steps.length, 2);
  assert.equal(v24.steps[0].id, 'test');
  assert.equal(v24.steps[1].id, 'batch');
});
