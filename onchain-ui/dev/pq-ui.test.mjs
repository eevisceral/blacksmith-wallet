import test from 'node:test';
import assert from 'node:assert/strict';
import { KERNEL_IMPL, KERNEL_IMPL_V21 } from '../kernel.mjs';
import { ETHEREUM_L1_GENESIS_HASH, EVIDENCE_STATE, evaluateRetryGuardrail } from '../../pq-protocol/evidence.mjs';
import { keccak256 } from '../keccak.mjs';
import { PROTOCOL_VERSION, SIZES } from '../../pq-protocol/constants.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../../pq-protocol/manifest.mjs';
import {
  bytesToHex,
  computeOperationId,
  decodeOperation,
  encodeOperation,
  hexToBytes,
} from '../../pq-protocol/codec.mjs';
import { VAULT_SELECTORS } from '../../pq-protocol/abi.mjs';
import { initPqUi } from '../pq-ui.mjs';
import {
  normalizeLocalSignerUrl,
  parseSignedEnvelopeText,
  handoffToSignerDaemon,
  pingSignerDaemon,
} from '../pq-bridge.mjs';
import { evaluatePreMigrationChecks, planV1Migration } from '../pq-migrate.mjs';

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
  const oversized = JSON.stringify({ envelope, note: '€'.repeat(32 * 1024) });
  assert.throws(() => parseSignedEnvelopeText(oversized), /transport limit/);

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
    batchPrefundWei: prefund * 2n,
  });
  assert.equal(v24.ok, true);
  assert.equal(v24.canBatch, true);
  assert.equal(v24.steps.length, 2);
  assert.equal(v24.steps[0].id, 'test');
  assert.equal(v24.steps[1].id, 'batch');
  assert.equal(BigInt(v24.steps[1].depositWei), 5n * 10n ** 16n - 2n * prefund);
});

test('evaluateRetryGuardrail enforces explicit Link (ordinarySeq/VOID) or Wait (finalizedTimestamp >= validUntil)', () => {
  const inFlight = [{ id: '0xop1', kind: 'PQVault.pay', status: 'submitted', sequence: 3, validUntil: 2000 }];

  // 1. Ambiguous PAY retry without explicitLink is blocked while finalizedTimestamp < validUntil
  const blockedAuto = evaluateRetryGuardrail({
    journal: inFlight,
    opKind: 1,
    sequence: 3n,
    onchainOrdinarySeq: 3n,
    finalizedTimestamp: 1999,
    explicitLink: false,
  });
  assert.equal(blockedAuto.allowed, false);
  assert.equal(blockedAuto.mode, 'blocked');
  assert.match(blockedAuto.reason, /Link/);
  assert.match(blockedAuto.reason, /Wait/);

  // 2. Unlinked PAY at a different sequence is blocked even with explicitLink: true
  const blockedDiffSeq = evaluateRetryGuardrail({
    journal: inFlight,
    opKind: 1,
    sequence: 4n,
    onchainOrdinarySeq: 3n,
    finalizedTimestamp: 1999,
    explicitLink: true,
  });
  assert.equal(blockedDiffSeq.allowed, false);

  // 3. Explicit Link via VOID at exact ordinarySeq is allowed
  const linkedVoid = evaluateRetryGuardrail({
    journal: inFlight,
    opKind: 2,
    sequence: 3n,
    onchainOrdinarySeq: 3n,
    finalizedTimestamp: 1999,
    explicitLink: false,
  });
  assert.equal(linkedVoid.allowed, true);
  assert.equal(linkedVoid.mode, 'linked_void');

  // 4. Explicit Link via replacement PAY at exact ordinarySeq is allowed
  const linkedPay = evaluateRetryGuardrail({
    journal: inFlight,
    opKind: 1,
    sequence: 3n,
    onchainOrdinarySeq: 3n,
    finalizedTimestamp: 1999,
    explicitLink: true,
  });
  assert.equal(linkedPay.allowed, true);
  assert.equal(linkedPay.mode, 'linked_replace');

  // 5. Wait path: allowed once finalizedTimestamp >= validUntil
  const waited = evaluateRetryGuardrail({
    journal: inFlight,
    opKind: 1,
    sequence: 3n,
    onchainOrdinarySeq: 3n,
    finalizedTimestamp: 2000,
    explicitLink: false,
  });
  assert.equal(waited.allowed, true);
  assert.equal(waited.mode, 'wait_satisfied');

  // 6. Cleared once on-chain ordinarySeq advances past prior sequence
  const consumed = evaluateRetryGuardrail({
    journal: inFlight,
    opKind: 1,
    sequence: 4n,
    onchainOrdinarySeq: 4n,
    finalizedTimestamp: 1500,
    explicitLink: false,
  });
  assert.equal(consumed.allowed, true);
  assert.equal(consumed.mode, 'clear');
});

test('planV1Migration enforces pre-migration PQ gas dust and recovery-readiness checks', () => {
  const prefund = 10n ** 15n;
  const dailyPk = '0x' + '11'.repeat(32);
  const recoveryPk = '0x' + '22'.repeat(32);
  const zeroPk = '0x' + '00'.repeat(32);

  // 1. Zero recoveryPk is blocked
  const zeroRec = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 0n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    destDailyPk: dailyPk,
    destRecoveryPk: zeroPk,
    recoveryReadinessConfirmed: true,
    baseFeePerGas: 10n * 10n ** 9n,
    prefundWei: prefund,
  });
  assert.equal(zeroRec.ok, false);
  assert.equal(zeroRec.blockedBy, 'invalid_recovery_pk');

  // 2. Unconfirmed recovery readiness is blocked
  const unconfirmed = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 10n ** 18n,
    legacyDepositWei: 0n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    destDailyPk: dailyPk,
    destRecoveryPk: recoveryPk,
    recoveryReadinessConfirmed: false,
    baseFeePerGas: 10n * 10n ** 9n,
    prefundWei: prefund,
  });
  assert.equal(unconfirmed.ok, false);
  assert.equal(unconfirmed.blockedBy, 'recovery_readiness');

  // 3. Projected vault ETH below L1 PQ gas dust (at 10 gwei, 5M gas = 0.05 ETH) is blocked
  const dust = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 2n * 10n ** 16n, // 0.02 ETH < 0.05 ETH min
    legacyDepositWei: 0n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    destDailyPk: dailyPk,
    destRecoveryPk: recoveryPk,
    destBalanceWei: 0n,
    recoveryReadinessConfirmed: true,
    baseFeePerGas: 10n * 10n ** 9n,
    prefundWei: prefund,
  });
  assert.equal(dust.ok, false);
  assert.equal(dust.blockedBy, 'pq_gas_dust');
  assert.equal(dust.pqGasCheck.sufficientForOrdinary, false);

  // 4. Covers ordinary gas (0.05 ETH) but below recommended 15M-gas recovery reserve (0.15 ETH) -> allowed with warning
  const warnPlan = planV1Migration({
    chainId: 1,
    legacyAa: LEGACY_AA,
    legacyDeployed: true,
    legacyImpl: KERNEL_IMPL,
    legacyEthWei: 8n * 10n ** 16n, // 0.08 ETH
    legacyDepositWei: 0n,
    destVault: DEST_VAULT,
    destDeployed: true,
    destEvidenceState: EVIDENCE_STATE.VERIFIED,
    destDailyPk: dailyPk,
    destRecoveryPk: recoveryPk,
    destBalanceWei: 0n,
    recoveryReadinessConfirmed: true,
    baseFeePerGas: 10n * 10n ** 9n,
    prefundWei: prefund,
  });
  assert.equal(warnPlan.ok, true);
  assert.equal(warnPlan.pqGasCheck.sufficientForOrdinary, true);
  assert.equal(warnPlan.pqGasCheck.sufficientForRecovery, false);
  assert.equal(warnPlan.warnings.length, 1);

  // 5. Healthy balance (1 ETH) + confirmed recovery readiness -> clean pass with zero warnings
  const okCheck = evaluatePreMigrationChecks({
    destDailyPk: dailyPk,
    destRecoveryPk: recoveryPk,
    recoveryReadinessConfirmed: true,
    destBalanceWei: 0n,
    totalSweepWei: 10n ** 18n,
    baseFeePerGas: 10n * 10n ** 9n,
  });
  assert.equal(okCheck.ok, true);
  assert.equal(okCheck.warnings.length, 0);
  assert.equal(okCheck.pqGasCheck.sufficientForRecovery, true);
});

test('pq-ui anchors validFrom to latestBlock.timestamp, fails closed on Beacon outage/input edits, clears stale SignedEnvelope, and gates recovery buttons', async () => {
  const realFetch = globalThis.fetch;
  const realDoc = globalThis.document;
  const realLs = globalThis.localStorage;

  class El {
    constructor(id) {
      this.id = id;
      this.value = '';
      this.textContent = '';
      this.innerHTML = '';
      this.hidden = false;
      this.disabled = false;
      this.checked = false;
      this.dataset = {};
      this.attrs = {};
      this.listeners = {};
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    removeAttribute(k) { delete this.attrs[k]; }
    getAttribute(k) { return this.attrs[k] ?? null; }
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
    async click() { if (!this.disabled && this.onclick) await this.onclick({ target: this, preventDefault() {} }); }
    fire(ev) {
      if (ev === 'input' && this.oninput) this.oninput({ target: this });
      if (ev === 'change' && this.onchange) this.onchange({ target: this });
      for (const fn of this.listeners[ev] || []) fn({ target: this });
    }
  }

  const ids = [
    'panel-pq', 'pqBalance', 'pqEvBadge', 'pqBaseWarn', 'pqEvExplain',
    'pqVaultBar', 'pqVaultLinks', 'pqVaultShort', 'pqCopyVault', 'pqOpenVault',
    'pqReceiveToggle', 'pqRefreshBtn', 'pqSetupToggle', 'pqSetupBox',
    'pqVaultIn', 'pqInspectBtn', 'pqVaultErr',
    'pqCodeHashIn', 'pqCodeHashErr', 'pqBeaconIn', 'pqBeaconErr',
    'pqStateOut', 'pqStatusGrid', 'pqReceiveBox', 'pqReceiveAddr', 'pqCopyReceive',
    'pqRecBox', 'pqRecMeta', 'pqFinalizeBtn', 'pqExpireBtn',
    'pqBatchToggle', 'pqSinglePay', 'pqBatchPay', 'pqToIn', 'pqAmtIn',
    'pqSignStatus', 'pqOpKind', 'pqLegsIn', 'pqLegsErr',
    'pqMaskField', 'pqChangeMask', 'pqKeyFields', 'pqNewDailyIn', 'pqNewRecoveryIn',
    'pqCancelField', 'pqPendingIdIn', 'pqEpochIn', 'pqSeqIn',
    'pqDraftBtn', 'pqSecDraftBtn', 'pqExportBtn', 'pqDraftBox', 'pqDraftOut',
    'pqSignerUrl', 'pqSignerUrlErr', 'pqHandoffBtn', 'pqSignerToken',
    'pqImportFile', 'pqSignedIn', 'pqSubmitBtn', 'pqJournal',
    'pqMigTest', 'pqMigPlanBtn', 'pqMigRun', 'pqMigReset', 'pqMigOut',
    'pqFactoryIn', 'pqDeployDailyIn', 'pqDeployRecoveryIn', 'pqDeploySaltIn', 'pqDeployPredict', 'pqPredictBtn', 'pqDeployBtn',
  ];
  const els = new Map(ids.map((id) => [id, new El(id)]));
  els.get('pqOpKind').value = 'ROTATE';
  els.get('pqChangeMask').value = '1';
  els.get('pqReceiveToggle').hidden = true;
  els.get('pqReceiveBox').hidden = true;
  els.get('pqRecBox').hidden = true;
  els.get('pqBatchPay').hidden = true;

  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.document = { getElementById: (id) => els.get(id) ?? null };

  const pad32 = (h) => h.padStart(64, '0');
  const blockTs = Math.floor(Date.now() / 1000) - 9;
  let recoveryMode = 'waiting'; // 'waiting' | 'eligible' | 'expired'
  let beaconFail = false;

  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes('/eth/v2/beacon/blocks/finalized')) {
      if (beaconFail) return { ok: false, status: 500, json: async () => ({}) };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { message: { body: { execution_payload: { block_number: '90', block_hash: '0x' + 'aa'.repeat(32), state_root: '0x' + '12'.repeat(32) } } } },
        }),
      };
    }
    const req = JSON.parse(String(init?.body || '{}'));
    let result = null;
    if (req.method === 'eth_chainId') result = '0x1';
    else if (req.method === 'eth_getBlockByNumber') {
      const tag = req.params[0];
      result = tag === '0x0'
        ? { number: '0x0', hash: ETHEREUM_L1_GENESIS_HASH }
        : tag === 'latest'
        ? { number: '0x64', hash: '0x' + 'bb'.repeat(32), timestamp: '0x' + blockTs.toString(16), stateRoot: '0x' + '12'.repeat(32) }
        : { number: '0x5a', hash: '0x' + 'aa'.repeat(32), timestamp: '0x' + (blockTs - 20).toString(16), stateRoot: '0x' + '12'.repeat(32) };
    } else if (req.method === 'eth_getCode') result = '0x60016001';
    else if (req.method === 'eth_getBalance') result = '0xde0b6b3a7640000';
    else if (req.method === 'eth_call') {
      const data = req.params[0]?.data;
      if (data === VAULT_SELECTORS.vaultState) {
        result = '0x' + pad32('1'.repeat(64)) + pad32('2'.repeat(64)) + pad32('0') + pad32('0') + pad32('0') + pad32('0') + pad32('1');
      } else if (data === VAULT_SELECTORS.pendingRecovery) {
        const elig = recoveryMode === 'waiting' ? blockTs + 3600 : blockTs - 3600;
        const exp = recoveryMode === 'expired' ? blockTs - 10 : blockTs + 7200;
        result = '0x' + pad32('ab'.repeat(32)) + pad32('3'.repeat(64)) + pad32('4'.repeat(64)) + pad32('0') + pad32((blockTs - 100).toString(16)) + pad32(elig.toString(16)) + pad32(exp.toString(16)) + pad32('1');
      } else if (data === VAULT_SELECTORS.verifier) result = '0x' + pad32(LEGACY_AA.slice(2));
      else if (data === VAULT_SELECTORS.profileId) result = FIRST_RELEASE_PROFILE_ID;
      else if (data && data.startsWith('0x')) result = '0x' + pad32(DEST_VAULT.slice(2));
    }
    const payload = JSON.stringify({ jsonrpc: '2.0', id: req.id, result });
    return { ok: true, status: 200, text: async () => payload, json: async () => JSON.parse(payload) };
  };

  try {
    initPqUi({
      getChainId: () => 1,
      getEoa: () => LEGACY_AA,
      getProvider: () => ({ request: async () => '0x' + '99'.repeat(32) }),
      getRpcUrl: () => 'http://127.0.0.1:8545',
      ensureRpc: async () => {},
      isExclusiveRpc: () => true,
      setStatus: () => {},
    });

    els.get('pqVaultIn').value = DEST_VAULT;
    els.get('pqBeaconIn').value = 'http://127.0.0.1:5052';
    // With default pinned FIRST_RELEASE_VAULT_CODE_HASH, mock 0x60016001 bytecode must fail closed as Disputed
    await els.get('pqInspectBtn').click();
    assert.equal(els.get('pqEvBadge').dataset.state, 'disputed');

    // Setting expectedCodeHash to the mock bytecode hash yields Verified
    els.get('pqCodeHashIn').value = keccak256(hexToBytes('0x60016001'));
    await els.get('pqInspectBtn').click();
    assert.equal(els.get('pqEvBadge').dataset.state, 'verified');
    assert.equal(els.get('pqEvBadge').textContent, 'Custom code hash');
    assert.equal(els.get('pqBalance').textContent, '1 ETH');
    assert.equal(els.get('pqSetupBox').hidden, true, 'setup disclosure must collapse once Verified');
    assert.equal(els.get('pqReceiveToggle').hidden, false, 'Receive toggle must appear when Verified');
    assert.equal(els.get('pqReceiveBox').hidden, true, 'Receive details stay collapsed until toggled');
    await els.get('pqReceiveToggle').click();
    assert.equal(els.get('pqReceiveBox').hidden, false, 'clicking Receive opens verified receive details');
    // CREATE2 vault address prediction displays predicted address before deploying
    els.get('pqDeployDailyIn').value = '0x' + '11'.repeat(32);
    els.get('pqDeployRecoveryIn').value = '0x' + '22'.repeat(32);
    els.get('pqDeploySaltIn').value = '0x' + '00'.repeat(32);
    await els.get('pqPredictBtn').click();
    assert.equal(els.get('pqDeployPredict').hidden, false);
    assert.match(els.get('pqDeployPredict').textContent, /0xcaf52f1d5659f4ba2938a70ce97fea979a656701/i);
    assert.doesNotMatch(els.get('pqDeployPredict').textContent, new RegExp(DEST_VAULT, 'i'));

    // Waiting phase: both finalize and expire disabled
    assert.equal(els.get('pqFinalizeBtn').disabled, true);
    assert.equal(els.get('pqExpireBtn').disabled, true);

    // Eligible phase: finalize enabled, expire disabled
    recoveryMode = 'eligible';
    await els.get('pqInspectBtn').click();
    assert.equal(els.get('pqFinalizeBtn').disabled, false);
    assert.equal(els.get('pqExpireBtn').disabled, true);

    // Expired phase: finalize disabled, expire enabled
    recoveryMode = 'expired';
    await els.get('pqInspectBtn').click();
    assert.equal(els.get('pqFinalizeBtn').disabled, true);
    assert.equal(els.get('pqExpireBtn').disabled, false);

    // Draft single-recipient PAY: validFrom must be <= latest blockTs and stale pqSignedIn must be cleared
    els.get('pqSignedIn').value = '{"stale":true}';
    els.get('pqToIn').value = RECIP;
    els.get('pqAmtIn').value = '0.1';
    await els.get('pqDraftBtn').click();
    const drafted = JSON.parse(els.get('pqDraftOut').value);
    const decoded = decodeOperation(hexToBytes(drafted.intent.opHex));
    assert.ok(Number(decoded.validFrom) <= blockTs, 'validFrom must not exceed latest block.timestamp');
    assert.equal(els.get('pqSignedIn').value, '', 'drafting must clear stale SignedEnvelope');
    assert.equal(els.get('pqSubmitBtn').disabled, true, 'submit must be disabled after new draft');

    // Batch toggle + multi-leg PAY
    await els.get('pqBatchToggle').click();
    assert.equal(els.get('pqBatchPay').hidden, false);
    els.get('pqLegsIn').value = `${RECIP}, 0.1\n${LEGACY_AA}, 0.2`;
    await els.get('pqDraftBtn').click();
    const batchDecoded = decodeOperation(hexToBytes(JSON.parse(els.get('pqDraftOut').value).intent.opHex));
    assert.equal(batchDecoded.legs.length, 2, 'batch send must encode 2 legs');

    els.get('pqSignedIn').value = 'stale';
    await els.get('pqBatchToggle').click();
    assert.equal(els.get('pqSignedIn').value, '');
    els.get('pqToIn').value = '';
    els.get('pqAmtIn').value = '';
    await els.get('pqDraftBtn').click();
    assert.equal(els.get('pqDraftOut').value, '', 'hidden batch legs must never be drafted');

    // Security & Recovery draft (ROTATE)
    els.get('pqOpKind').value = 'ROTATE';
    els.get('pqChangeMask').value = '1';
    els.get('pqNewDailyIn').value = '0x' + 'aa'.repeat(32);
    els.get('pqNewRecoveryIn').value = '0x' + 'bb'.repeat(32);
    await els.get('pqSecDraftBtn').click();
    assert.match(els.get('pqSubmitBtn').textContent, /key rotation/i);

    // Unreachable Beacon API must fail closed: Needs verification, hide Receive, expand setup
    beaconFail = true;
    await els.get('pqInspectBtn').click();
    assert.equal(els.get('pqEvBadge').dataset.state, 'degraded');
    assert.equal(els.get('pqEvBadge').textContent, 'Needs verification');
    assert.equal(els.get('pqReceiveToggle').hidden, true);
    assert.equal(els.get('pqReceiveBox').hidden, true);
    assert.equal(els.get('pqSetupBox').hidden, false);

    // Re-verify, then editing Beacon input must invalidate Verified state immediately
    beaconFail = false;
    await els.get('pqInspectBtn').click();
    assert.equal(els.get('pqEvBadge').dataset.state, 'verified');
    els.get('pqBeaconIn').value = 'http://127.0.0.1:5053';
    els.get('pqBeaconIn').fire('input');
    assert.equal(els.get('pqEvBadge').dataset.state, 'unchecked');
    assert.equal(els.get('pqReceiveToggle').hidden, true);
    assert.equal(els.get('pqReceiveBox').hidden, true);
  } finally {
    globalThis.fetch = realFetch;
    globalThis.document = realDoc;
    globalThis.localStorage = realLs;
  }
});

test('migration requires successful matching Kernel event even when handleOps succeeds', async () => {
  const { ENTRY_POINT, USER_OP_TOPIC } = await import('../kernel.mjs');
  const { migrationStatus } = await import('../pq-migrate.mjs');
  const step = { txHash: '0x' + '11'.repeat(32), userOpHash: '0x' + '22'.repeat(32) };
  const receipt = { transactionHash: step.txHash, status: '0x1', logs: [] };
  const status = () => migrationStatus(step, LEGACY_AA, receipt);
  assert.equal(status(), 'submitted');
  const log = {
    address: ENTRY_POINT,
    topics: [USER_OP_TOPIC, step.userOpHash, '0x' + LEGACY_AA.slice(2).padStart(64, '0')],
    data: '0x' + '0'.repeat(256),
  };
  receipt.logs.push(log);
  assert.equal(status(), 'reverted');
  log.data = '0x' + '0'.repeat(127) + '1' + '0'.repeat(128);
  assert.equal(status(), 'confirmed');
  log.topics[1] = step.txHash;
  assert.equal(status(), 'submitted');
  receipt.status = '0x0';
  assert.equal(status(), 'reverted');
});

test('browser CREATE2 matches the offline signer and requires two agreeing Ethereum readers', async () => {
  const { readFileSync } = await import('node:fs');
  const { localVault, creationCode, confirmDestination } = await import('../pq-create2.mjs');
  const { FIRST_RELEASE_FACTORY_ADDRESS: factory, FIRST_RELEASE_VERIFIER_ADDRESS: verifier } =
    await import('../../pq-protocol/manifest.mjs');
  const { VAULT_SELECTORS } = await import('../../pq-protocol/abi.mjs');
  assert.deepEqual(Buffer.from(creationCode, 'base64'),
    readFileSync(new URL('../../signer/crates/pq-core/src/pq_vault_creation_code.bin', import.meta.url)));
  const input = ['1111', '2222', '2a'].map(v => '0x' + v.padStart(64, '0'));
  assert.equal(localVault(factory, ...input), '0x574b09fb5fbaa1c9fd43068ddd9e1f1a271958e7');
  assert.throws(() => localVault(verifier, ...input), /pinned/);
  const reader = byte => async (method, params) => {
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_getBlockByNumber') return params[0] === '0x0' ? { hash: ETHEREUM_L1_GENESIS_HASH } :
      { number: '0x10', timestamp: '0x64', hash: '0x' + byte.repeat(32) };
    if (method === 'eth_getCode') return '0x6001';
    return params[0].data === VAULT_SELECTORS.verifier ? '0x' + verifier.slice(2).padStart(64, '0') : FIRST_RELEASE_PROFILE_ID;
  };
  await confirmDestination([reader('11'), reader('11')], factory, null, 101000);
  await assert.rejects(confirmDestination([reader('11'), reader('22')], factory, null, 101000), /disagree/);
  await assert.rejects(confirmDestination([reader('11')], factory), /independent/);
});
