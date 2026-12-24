import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ZERO_ADDR } from '../../onchain-ui/kernel.mjs';
import { PARAM_CONDITION, sessionMerkle } from '../session-merkle.mjs';
import {
  ACCOUNT_EPOCH_SEL,
  BUMP_EPOCH_SEL,
  DISABLE_SESSION_SEL,
  ENABLE_SESSION_SEL,
  ERC7579_MODULE_TYPE,
  IS_SESSION_ACTIVE_SEL,
  REMAINING_BUDGET_SEL,
  REMOVE_SPEND_LIMIT_SEL,
  SET_HOOK_PAUSED_SEL,
  SET_RECIPIENT_ALLOWED_SEL,
  SET_RECIPIENT_ALLOWLIST_ENABLED_SEL,
  SET_SPEND_LIMIT_SEL,
  SET_TARGET_SELECTOR_ALLOWED_SEL,
  SET_TARGET_SELECTOR_ALLOWLIST_ENABLED_SEL,
  compilePolicyToErc7579Config,
  decodeCallData,
  encodeAccountEpoch,
  encodeBumpEpoch,
  encodeDisableSession,
  encodeEnableSession,
  encodeHookConfigBatch,
  encodeInstallSpendLimitHook,
  encodeIsSessionActive,
  encodeRemainingBudget,
  encodeRemoveSpendLimit,
  encodeSessionDisable,
  encodeSessionEnable,
  encodeSessionSignature,
  encodeSetHookPaused,
  encodeSetRecipientAllowed,
  encodeSetRecipientAllowlistEnabled,
  encodeSetSpendLimit,
  encodeSetTargetSelectorAllowed,
  encodeSetTargetSelectorAllowlistEnabled,
  erc7579V07Adapter,
} from '../adapters/erc7579-v07.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CONTRACTS_DIR = join(REPO_ROOT, 'onchain-ui', 'contracts');

const ACCOUNT = '0xb2358b064f5ea10543cf8034c8576b2e6bfd3be3';
const HOOK = '0x1111111111111111111111111111111111111111';
const VALIDATOR = '0x2222222222222222222222222222222222222222';
const SESSION_KEY = '0x6666666666666666666666666666666666666666';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const DEST = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const BOB = '0x3333333333333333333333333333333333333333';

function addrWord(a) {
  return String(a).replace(/^0x/i, '').toLowerCase().padStart(64, '0');
}

function u256(n) {
  return BigInt(n).toString(16).padStart(64, '0');
}

test('Phase 7: BlacksmithSpendHook calldata encoders & ERC-7579 batch round-trip', () => {
  const setLim = encodeSetSpendLimit({ token: USDC, limitWei: 1_000_000n, windowSeconds: 3600 });
  assert.equal(setLim, '0x' + SET_SPEND_LIMIT_SEL + addrWord(USDC) + u256(1_000_000n) + u256(3600));

  const remLim = encodeRemoveSpendLimit({ token: USDC });
  assert.equal(remLim, '0x' + REMOVE_SPEND_LIMIT_SEL + addrWord(USDC));

  const setRecip = encodeSetRecipientAllowed({ recipient: DEST, allowed: true });
  assert.equal(setRecip, '0x' + SET_RECIPIENT_ALLOWED_SEL + addrWord(DEST) + u256(1));

  const togRecip = encodeSetRecipientAllowlistEnabled({ enabled: false });
  assert.equal(togRecip, '0x' + SET_RECIPIENT_ALLOWLIST_ENABLED_SEL + u256(0));

  const setTS = encodeSetTargetSelectorAllowed({ target: USDC, selector: '0xa9059cbb', allowed: true });
  assert.equal(setTS, '0x' + SET_TARGET_SELECTOR_ALLOWED_SEL + addrWord(USDC) + 'a9059cbb'.padEnd(64, '0') + u256(1));

  const togTS = encodeSetTargetSelectorAllowlistEnabled({ enabled: true });
  assert.equal(togTS, '0x' + SET_TARGET_SELECTOR_ALLOWLIST_ENABLED_SEL + u256(1));

  const pauseCd = encodeSetHookPaused({ paused: true });
  assert.equal(pauseCd, '0x' + SET_HOOK_PAUSED_SEL + u256(1));

  const remBudget = encodeRemainingBudget({ account: ACCOUNT, token: ZERO_ADDR });
  assert.equal(remBudget, '0x' + REMAINING_BUDGET_SEL + addrWord(ACCOUNT) + addrWord(ZERO_ADDR));

  // Single action wraps in ERC-7579 single execute
  const singleWrapped = encodeHookConfigBatch({ hook: HOOK, paused: true });
  const decSingle = decodeCallData(singleWrapped);
  assert.equal(decSingle.kind, 'execute');
  assert.equal(decSingle.calls.length, 1);
  assert.equal(decSingle.calls[0].to, HOOK.toLowerCase());
  assert.equal(decSingle.calls[0].data, pauseCd);

  // Multi-action wraps in ERC-7579 executeBatch
  const batchWrapped = encodeHookConfigBatch({
    hook: HOOK,
    limits: [{ token: USDC, limitWei: 500_000n, windowSeconds: 86400 }],
    recipients: [DEST, { recipient: BOB, allowed: false }],
    recipientAllowlistEnabled: true,
    targetSelectors: [{ target: USDC, selector: '0xa9059cbb', allowed: true }],
    targetSelectorAllowlistEnabled: true,
  });
  const decBatch = decodeCallData(batchWrapped);
  assert.equal(decBatch.kind, 'executeBatch');
  assert.equal(decBatch.calls.length, 6);
  for (const c of decBatch.calls) {
    assert.equal(c.to, HOOK.toLowerCase());
    assert.equal(c.value, 0n);
  }
  assert.equal(decBatch.calls[0].data, encodeSetSpendLimit({ token: USDC, limitWei: 500_000n, windowSeconds: 86400 }));
  assert.equal(decBatch.calls[5].data, togTS);

  // Validation guards
  assert.throws(() => encodeSetSpendLimit({ token: ZERO_ADDR, limitWei: 0n, windowSeconds: 60 }), /greater than zero/);
  assert.throws(() => encodeSetSpendLimit({ token: ZERO_ADDR, limitWei: 1n << 128n, windowSeconds: 60 }), /exceeds maximum/);
  assert.throws(() => encodeSetTargetSelectorAllowed({ target: USDC, selector: '0x1234', allowed: true }), /4 bytes/);
  assert.throws(() => encodeHookConfigBatch({ hook: HOOK }), /at least one configuration action/);
});

test('Phase 7: BlacksmithSessionValidator O(1) epoch revocation & signature encoders', () => {
  const root = '0x' + 'ab'.repeat(32);
  const enRaw = encodeEnableSession({
    sessionKey: SESSION_KEY,
    merkleRoot: root,
    validAfter: 1000,
    validUntil: 5000,
  });
  assert.equal(enRaw, '0x' + ENABLE_SESSION_SEL + addrWord(SESSION_KEY) + 'ab'.repeat(32) + u256(1000) + u256(5000));

  const enWrapped = encodeEnableSession({
    validator: VALIDATOR,
    sessionKey: SESSION_KEY,
    merkleRoot: root,
    validAfter: 1000,
    validUntil: 5000,
    wrapExecute: true,
  });
  const decEn = decodeCallData(enWrapped);
  assert.equal(decEn.kind, 'execute');
  assert.equal(decEn.calls[0].to, VALIDATOR.toLowerCase());
  assert.equal(decEn.calls[0].data, enRaw);

  const disRaw = encodeDisableSession({ sessionKey: SESSION_KEY });
  assert.equal(disRaw, '0x' + DISABLE_SESSION_SEL + addrWord(SESSION_KEY));

  // O(1) bumpEpoch() raw and wrapped in ERC-7579 execute
  const bumpRaw = encodeBumpEpoch({ wrapExecute: false });
  assert.equal(bumpRaw, '0x' + BUMP_EPOCH_SEL);
  const bumpWrapped = encodeBumpEpoch({ validator: VALIDATOR });
  const decBump = decodeCallData(bumpWrapped);
  assert.equal(decBump.kind, 'execute');
  assert.equal(decBump.calls[0].to, VALIDATOR.toLowerCase());
  assert.equal(decBump.calls[0].value, 0n);
  assert.equal(decBump.calls[0].data, bumpRaw);

  // View helpers
  assert.equal(encodeAccountEpoch({ account: ACCOUNT }), '0x' + ACCOUNT_EPOCH_SEL + addrWord(ACCOUNT));
  assert.equal(
    encodeIsSessionActive({ account: ACCOUNT, sessionKey: SESSION_KEY }),
    '0x' + IS_SESSION_ACTIVE_SEL + addrWord(ACCOUNT) + addrWord(SESSION_KEY),
  );

  // Signature encoding: unrestricted (85 bytes = 20 + 65)
  const fakeSig = '0x' + '11'.repeat(64) + '1b';
  const unres = encodeSessionSignature({ sessionKey: SESSION_KEY, ecdsaSig: fakeSig });
  assert.equal((unres.length - 2) / 2, 85);
  assert.equal(unres.slice(0, 42), SESSION_KEY.toLowerCase());

  // Signature encoding: single Merkle permission proof
  const perm = {
    index: 0,
    target: USDC,
    sig: '0xa9059cbb',
    valueLimit: 0n,
    rules: [
      { offset: 0, condition: PARAM_CONDITION.EQUAL, param: '0x' + addrWord(DEST) },
      { offset: 32, condition: PARAM_CONDITION.LESS_THAN_OR_EQUAL, param: '0x' + u256(1_000_000n) },
    ],
    executionRule: { validAfter: 0, interval: 0, runs: 0 },
    operation: 0,
  };
  const tree = sessionMerkle({ permissions: [perm] });
  assert.equal(tree.root, '0xe918aa63b7493230684ae1eaca4f818e2aa7238ba4aefa662313a11880cee33f');
  const singleProofSig = encodeSessionSignature({
    sessionKey: SESSION_KEY,
    ecdsaSig: fakeSig,
    permission: perm,
    proof: tree.proofs[0],
  });
  assert.ok((singleProofSig.length - 2) / 2 > 85);

  // Signature encoding: batch Merkle proof
  const batchProofSig = encodeSessionSignature({
    sessionKey: SESSION_KEY,
    ecdsaSig: fakeSig,
    permissions: [perm],
    proofs: [tree.proofs[0]],
  });
  assert.ok((batchProofSig.length - 2) / 2 > 85);

  // Validation guards
  assert.throws(() => encodeSessionSignature({ sessionKey: SESSION_KEY, ecdsaSig: '0x1234' }), /65 bytes/);
  assert.throws(
    () => encodeEnableSession({ sessionKey: SESSION_KEY, validAfter: 500, validUntil: 500 }),
    /greater than validAfter/,
  );

  // Adapter object exports all new V2 helpers
  assert.equal(erc7579V07Adapter.encodeBumpEpoch, encodeBumpEpoch);
  assert.equal(erc7579V07Adapter.encodeHookConfigBatch, encodeHookConfigBatch);
  assert.equal(erc7579V07Adapter.compilePolicyToErc7579Config, compilePolicyToErc7579Config);
});

test('Phase 7: compilePolicyToErc7579Config compiles Policy v2 into dual-enforced V2 calldata', () => {
  const policy = {
    max_native_wei: (10n ** 17n).toString(),
    max_erc20: { [USDC]: '1000000' },
    allow_recipients: [DEST, BOB],
    windows: {
      '1h': { max_native_wei: (5n * 10n ** 16n).toString(), max_erc20: { [USDC]: '500000' } },
      '24h': { max_native_wei: (5n * 10n ** 17n).toString(), max_erc20: { [USDC]: '2000000' } },
    },
    gas_limits: { max_fee_per_gas_wei: '50000000000' },
  };

  assert.deepEqual(compilePolicyToErc7579Config(policy).onchainEnforced, []);
  const noLimits = compilePolicyToErc7579Config({ allow_recipients: [DEST] }, { hook: HOOK });
  assert.deepEqual(noLimits.onchainEnforced, []);
  assert.ok(noLimits.localOnly.some(rule => rule.includes('positive spend limit')));
  const compiled = compilePolicyToErc7579Config(policy, {
    hook: HOOK,
    validator: VALIDATOR,
    sessionKey: SESSION_KEY,
    validAfter: 1_750_000_000,
    validUntil: 1_750_086_400,
  });

  // Tightest window (1h) selected for both native ETH and USDC
  assert.equal(compiled.limits.length, 2);
  assert.equal(compiled.limits[0].token, ZERO_ADDR);
  assert.equal(compiled.limits[0].limitWei, 5n * 10n ** 16n);
  assert.equal(compiled.limits[0].windowSeconds, 3600n);
  assert.equal(compiled.limits[1].token, USDC.toLowerCase());
  assert.equal(compiled.limits[1].limitWei, 500_000n);
  assert.equal(compiled.limits[1].windowSeconds, 3600n);

  // Hook install calldata decodes cleanly to moduleTypeId = 4
  const hookInst = decodeCallData(compiled.hookInstallCallData);
  assert.equal(hookInst.kind, 'installModule');
  assert.equal(hookInst.moduleTypeId, ERC7579_MODULE_TYPE.HOOK);
  assert.equal(hookInst.module, HOOK.toLowerCase());

  // Hook config batch sets the secondary ERC-20 limit + (target, selector) bounds
  const hookCfg = decodeCallData(compiled.hookConfigCallData);
  assert.equal(hookCfg.kind, 'executeBatch');
  assert.ok(hookCfg.calls.length >= 2);

  // Validator install calldata decodes cleanly to moduleTypeId = 1 with non-zero Merkle root
  assert.notEqual(compiled.merkleRoot, '0x' + '00'.repeat(32));
  assert.equal(compiled.permissions.length, 2);
  const valInst = decodeCallData(compiled.validatorInstallCallData);
  assert.equal(valInst.kind, 'installModule');
  assert.equal(valInst.moduleTypeId, ERC7579_MODULE_TYPE.VALIDATOR);
  assert.equal(valInst.module, VALIDATOR.toLowerCase());
  assert.ok(compiled.onchainEnforced.length >= 4);
  assert.ok(compiled.localOnly.some((s) => s.includes('gas_limits')));
});

test('Phase 7: JS selectors match compiled Solidity ABI methodIdentifiers (forge inspect)', (t) => {
  const probe = spawnSync('forge', ['--version'], { encoding: 'utf8' });
  if (probe.error || probe.status !== 0) {
    t.skip('forge not installed on PATH');
    return;
  }

  function inspectSelectors(contractName) {
    const r = spawnSync('forge', ['inspect', contractName, 'methodIdentifiers', '--json'], {
      cwd: CONTRACTS_DIR,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, `forge inspect ${contractName} failed: ${r.stderr}`);
    return JSON.parse(r.stdout);
  }

  const hookIds = inspectSelectors('BlacksmithSpendHook');
  assert.equal(SET_SPEND_LIMIT_SEL, hookIds['setSpendLimit(address,uint128,uint64)']);
  assert.equal(REMOVE_SPEND_LIMIT_SEL, hookIds['removeSpendLimit(address)']);
  assert.equal(SET_RECIPIENT_ALLOWED_SEL, hookIds['setRecipientAllowed(address,bool)']);
  assert.equal(SET_RECIPIENT_ALLOWLIST_ENABLED_SEL, hookIds['setRecipientAllowlistEnabled(bool)']);
  assert.equal(SET_TARGET_SELECTOR_ALLOWED_SEL, hookIds['setTargetSelectorAllowed(address,bytes4,bool)']);
  assert.equal(SET_TARGET_SELECTOR_ALLOWLIST_ENABLED_SEL, hookIds['setTargetSelectorAllowlistEnabled(bool)']);
  assert.equal(SET_HOOK_PAUSED_SEL, hookIds['setPaused(bool)']);
  assert.equal(REMAINING_BUDGET_SEL, hookIds['remainingBudget(address,address)']);

  const valIds = inspectSelectors('BlacksmithSessionValidator');
  assert.equal(ENABLE_SESSION_SEL, valIds['enableSession(address,bytes32,uint48,uint48)']);
  assert.equal(DISABLE_SESSION_SEL, valIds['disableSession(address)']);
  assert.equal(BUMP_EPOCH_SEL, valIds['bumpEpoch()']);
  assert.equal(ACCOUNT_EPOCH_SEL, valIds['accountEpoch(address)']);
  assert.equal(IS_SESSION_ACTIVE_SEL, valIds['isSessionActive(address,address)']);

  // Also confirm install/uninstall helpers produce valid initData/deInitData for both contracts
  assert.ok(encodeInstallSpendLimitHook({ hook: HOOK, token: ZERO_ADDR, limitWei: 1n, windowSeconds: 60 }).startsWith('0x'));
  assert.ok(encodeSessionEnable({ validator: VALIDATOR, sessionKey: SESSION_KEY }).startsWith('0x'));
  assert.ok(encodeSessionDisable({ validator: VALIDATOR, sessionKey: SESSION_KEY }).startsWith('0x'));
});
