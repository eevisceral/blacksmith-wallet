import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { checkRecords } from '../../onchain-ui/dev/pin-check.mjs';
import {
  ACCOUNT_FACTORY,
  ENTRY_POINT,
  SESSION_KEY_VALIDATOR,
  ZERO_ADDR,
  encodeExecute,
  encodeExecuteBatch,
  encodeHandleOps,
  encodeSessionEnableData,
  encodeTransfer,
  hashUserOp,
  isAddress,
} from '../../onchain-ui/kernel.mjs';
import {
  ALCH_NET,
  CHAINS,
  SUPPORTED_CHAIN_IDS,
  VERSION_HOST,
  alchRpc,
  explorerAddress,
  explorerTx,
  gatewayUrl,
  isSupportedChain,
  pageHostFromLocation,
} from '../../onchain-ui/chains.mjs';
import { normChain as deployNormChain, rpcForChain } from '../../onchain-ui/dev/deploy.mjs';
import { keccak256 } from '../eth-crypto.mjs';
import { decodeCallData } from '../tools-decode.mjs';
import { encodeSessionDisableCall, liveSubmitGuards } from '../aa-sign.mjs';
import { callTool, normChain } from '../tools.mjs';
import {
  ACCOUNT_VERSIONS,
  DEFAULT_ACCOUNT_VERSION,
  detectAdapterFromCallData,
  detectAdapterFromUserOp,
  erc7579V07Adapter,
  getAdapter,
  kernelV2Adapter,
  listAdapters,
  normalizeAccountVersion,
} from '../adapters/index.mjs';
import {
  APPROVE_RECOVERY_SEL,
  CALLTYPE_BATCH,
  CALLTYPE_SINGLE,
  CANCEL_RECOVERY_SEL,
  ENTRY_POINT_V07,
  ERC7579_EXECUTE_SEL,
  ERC7579_MODULE_TYPE,
  EXECUTE_RECOVERY_SEL,
  EXECTYPE_TRY,
  HANDLE_OPS_V07_SEL,
  INITIATE_RECOVERY_SEL,
  INSTALL_MODULE_SEL,
  UNINSTALL_MODULE_SEL,
  encodeApproveRecovery,
  encodeCancelRecovery,
  encodeExecuteRecovery,
  encodeInitiateRecovery,
  encodeInstallGuardianRecovery,
  encodeInstallSpendLimitHook,
  encodeMode,
  encodeUninstallGuardianRecovery,
  encodeUninstallSpendLimitHook,
  packAccountGasLimits,
  packGasFees,
  unpackAccountGasLimits,
  unpackGasFees,
} from '../adapters/erc7579-v07.mjs';

const OWNER = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
const SENDER = '0xb2358b064f5ea10543cf8034c8576b2e6bfd3be3';
const RECIPIENT = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const TOKEN = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const HOOK = '0x1111111111111111111111111111111111111111';
const VALIDATOR = '0x2222222222222222222222222222222222222222';
const GUARDIAN_1 = '0x3333333333333333333333333333333333333333';
const GUARDIAN_2 = '0x4444444444444444444444444444444444444444';
const GUARDIAN_3 = '0x5555555555555555555555555555555555555555';
const SESSION_KEY = '0x6666666666666666666666666666666666666666';

function u256(n) {
  return BigInt(n).toString(16).padStart(64, '0');
}

function addrWord(a) {
  return String(a).replace(/^0x/i, '').toLowerCase().padStart(64, '0');
}

test('Multi-L2 chain registry covers Ethereum, Base, Arbitrum, Optimism, and Polygon', () => {
  assert.deepEqual([...SUPPORTED_CHAIN_IDS], [1, 8453, 42161, 10, 137]);
  for (const id of [1, 8453, 42161, 10, 137]) {
    assert.equal(isSupportedChain(id), true);
    const cfg = CHAINS[id];
    assert.ok(cfg && cfg.name, `missing chain ${id}`);
    assert.ok(Array.isArray(cfg.rpcs) && cfg.rpcs.length >= 3, `missing rpcs for ${id}`);
    assert.ok(Array.isArray(cfg.majors) && cfg.majors.length >= 10, `missing majors for ${id}`);
    for (const m of cfg.majors) assert.equal(isAddress(m), true, `invalid major ${m} on ${id}`);
    assert.ok(explorerTx(id, '0xabc').endsWith('0xabc'));
    assert.ok(explorerAddress(id, OWNER).includes('/address/'));
    assert.ok(ALCH_NET[id], `missing ALCH_NET for ${id}`);
    assert.equal(alchRpc('demoKey', id), `https://${ALCH_NET[id]}.g.alchemy.com/v2/demoKey`);
    assert.equal(gatewayUrl(id), `https://${VERSION_HOST}.${id}.w3link.io/`);
    const parsedWeb3 = pageHostFromLocation({ protocol: 'web3:', host: `${VERSION_HOST}:${id}`, pathname: '/' });
    assert.equal(parsedWeb3.addr, VERSION_HOST.toLowerCase());
    assert.equal(parsedWeb3.chain, id);
  }
  assert.equal(isSupportedChain(31337), false);
});

test('Multi-L2 normChain, deploy wrapper, and liveSubmitGuards accept 42161, 10, and 137', () => {
  const cases = [
    [42161, ['42161', 'arbitrum', 'arb', 'Arbitrum-One']],
    [10, ['10', 'optimism', 'op', 'OP']],
    [137, ['137', 'polygon', 'matic', 'pol']],
  ];
  for (const [id, aliases] of cases) {
    assert.equal(normChain(id), id);
    assert.equal(deployNormChain(id), id);
    for (const alias of aliases) {
      assert.equal(normChain(alias), id);
      assert.equal(deployNormChain(alias), id);
    }
    assert.equal(
      liveSubmitGuards({ exclusiveRpc: true, chain: id, rpcChainId: id, initCode: '0x', paymasterAndData: '0x' }),
      '',
    );
  }
  assert.equal(rpcForChain(42161, { ARB_RPC: 'http://127.0.0.1:8545' }).url, 'http://127.0.0.1:8545');
  assert.equal(rpcForChain(10, { OP_RPC: 'http://127.0.0.1:8545' }).url, 'http://127.0.0.1:8545');
  assert.equal(rpcForChain(137, { POLYGON_RPC: 'http://127.0.0.1:8545' }).url, 'http://127.0.0.1:8545');
  assert.match(rpcForChain(42161, {}).error, /ARB_RPC/);
  assert.match(rpcForChain(10, {}).error, /OP_RPC/);
  assert.match(rpcForChain(137, {}).error, /POLYGON_RPC/);
  assert.equal(ACCOUNT_FACTORY, '0xC1df2Df0C959FE14c453de649591Ac9AD6262Dbf');
  assert.equal(VERSION_HOST, checkRecords().host);
});

test('kernel-v2 adapter maintains 100% parity with kernel.mjs and tools-decode.mjs', () => {
  assert.equal(kernelV2Adapter.id, 'kernel-v2');
  assert.equal(kernelV2Adapter.entryPoint, ENTRY_POINT);
  assert.equal(kernelV2Adapter.accountFactory, ACCOUNT_FACTORY);

  const singleCd = kernelV2Adapter.encodeExecute(RECIPIENT, 10n ** 15n, '0x');
  assert.equal(singleCd, encodeExecute(RECIPIENT, 10n ** 15n, '0x'));
  assert.deepEqual(kernelV2Adapter.decodeCallData(singleCd), decodeCallData(singleCd));

  const batchCalls = [
    { to: RECIPIENT, value: 100n, data: '0x' },
    { to: TOKEN, value: 0n, data: encodeTransfer(RECIPIENT, 2500000n) },
  ];
  const batchCd = kernelV2Adapter.encodeExecuteBatch(batchCalls);
  assert.equal(batchCd, encodeExecuteBatch(batchCalls));
  assert.deepEqual(kernelV2Adapter.decodeCallData(batchCd), decodeCallData(batchCd));

  const rawOp = {
    sender: SENDER,
    nonce: 3n,
    initCode: '0x',
    callData: singleCd,
    callGasLimit: 200000n,
    verificationGasLimit: 300000n,
    preVerificationGas: 80000n,
    maxFeePerGas: 10n ** 9n,
    maxPriorityFeePerGas: 10n ** 9n,
    paymasterAndData: '0x',
    signature: '0x' + '00'.repeat(4) + '11'.repeat(65),
  };
  const packed = kernelV2Adapter.packUserOp(rawOp);
  for (const chainId of [1, 8453, 42161, 10, 137]) {
    assert.equal(kernelV2Adapter.hashUserOp(packed, chainId), hashUserOp(rawOp, chainId));
  }
  assert.equal(kernelV2Adapter.encodeHandleOps(packed, OWNER), encodeHandleOps(rawOp, OWNER));

  const enableParams = {
    sessionKey: SESSION_KEY,
    merkleRoot: '0x' + 'aa'.repeat(32),
    validAfter: 100,
    validUntil: 999999,
    nonce: 7n,
  };
  assert.equal(kernelV2Adapter.encodeSessionEnable(enableParams), encodeSessionEnableData(enableParams));
  assert.equal(
    kernelV2Adapter.encodeSessionDisable(SESSION_KEY, { wrapExecute: false }),
    encodeSessionDisableCall(SESSION_KEY),
  );
  assert.equal(
    kernelV2Adapter.encodeSessionDisable(SESSION_KEY),
    encodeExecute(SESSION_KEY_VALIDATOR, 0n, encodeSessionDisableCall(SESSION_KEY)),
  );
});

test('erc7579-v07 PackedUserOperation v0.7 packing, unpacking, and uint128 bounds', () => {
  const agl = packAccountGasLimits(350000n, 220000n);
  assert.equal(agl.length, 66);
  assert.deepEqual(unpackAccountGasLimits(agl), {
    verificationGasLimit: 350000n,
    callGasLimit: 220000n,
  });

  const gf = packGasFees(1_000_000_000n, 25_000_000_000n);
  assert.equal(gf.length, 66);
  assert.deepEqual(unpackGasFees(gf), {
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 25_000_000_000n,
  });

  const callData = erc7579V07Adapter.encodeExecute(RECIPIENT, 12345n, '0x');
  const packed = erc7579V07Adapter.packUserOp({
    sender: SENDER,
    nonce: 5n,
    factory: VALIDATOR,
    factoryData: '0xdeadbeef',
    callData,
    verificationGasLimit: 350000n,
    callGasLimit: 220000n,
    preVerificationGas: 85000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 25_000_000_000n,
    paymaster: HOOK,
    paymasterVerificationGasLimit: 100000n,
    paymasterPostOpGasLimit: 50000n,
    paymasterData: '0x1234',
    signature: '0x',
  });

  assert.equal(packed.accountGasLimits, agl);
  assert.equal(packed.gasFees, gf);
  assert.equal(packed.initCode, '0x' + VALIDATOR.slice(2).toLowerCase() + 'deadbeef');
  assert.equal(
    packed.paymasterAndData,
    '0x' +
      HOOK.slice(2).toLowerCase() +
      (100000n).toString(16).padStart(32, '0') +
      (50000n).toString(16).padStart(32, '0') +
      '1234',
  );

  const unpacked = erc7579V07Adapter.unpackUserOp(packed);
  assert.equal(unpacked.verificationGasLimit, 350000n);
  assert.equal(unpacked.callGasLimit, 220000n);
  assert.equal(unpacked.maxPriorityFeePerGas, 1_000_000_000n);
  assert.equal(unpacked.maxFeePerGas, 25_000_000_000n);

  // Overflow beyond uint128 must throw loud
  assert.throws(() => packAccountGasLimits(1n << 128n, 1n), /exceeds maximum/);
  assert.throws(() => packGasFees(1n, 1n << 128n), /exceeds maximum/);
});

test('erc7579-v07 hashUserOp matches EntryPoint v0.7 Solidity getUserOpHash golden vector', () => {
  assert.equal(ENTRY_POINT_V07, '0x0000000071727De22E5E9d8BAf0edAc6f37da032');
  assert.equal(ERC7579_EXECUTE_SEL, 'e9ae5c53');
  assert.equal(HANDLE_OPS_V07_SEL, '765e827f');

  const callData = erc7579V07Adapter.encodeExecute(RECIPIENT, 1n, '0x');
  const packed = erc7579V07Adapter.packUserOp({
    sender: SENDER,
    nonce: 0n,
    initCode: '0x',
    callData,
    verificationGasLimit: 300000n,
    callGasLimit: 200000n,
    preVerificationGas: 80000n,
    maxPriorityFeePerGas: 10n ** 9n,
    maxFeePerGas: 2n * 10n ** 9n,
    paymasterAndData: '0x',
    signature: '0x' + 'aa'.repeat(65),
  });

  // Independent Solidity EntryPoint v0.7 formula:
  // packHash = keccak256(abi.encode(sender, nonce, keccak256(initCode), keccak256(callData), accountGasLimits, preVerificationGas, gasFees, keccak256(paymasterAndData)))
  // userOpHash = keccak256(abi.encode(packHash, entryPoint, chainId))
  const expectedPackHash = keccak256(
    '0x' +
      addrWord(packed.sender) +
      u256(packed.nonce) +
      keccak256('0x').slice(2) +
      keccak256(packed.callData).slice(2) +
      packed.accountGasLimits.slice(2) +
      u256(packed.preVerificationGas) +
      packed.gasFees.slice(2) +
      keccak256('0x').slice(2),
  );
  const expectedHashEth = keccak256('0x' + expectedPackHash.slice(2) + addrWord(ENTRY_POINT_V07) + u256(1));
  const expectedHashArb = keccak256('0x' + expectedPackHash.slice(2) + addrWord(ENTRY_POINT_V07) + u256(42161));

  assert.equal(erc7579V07Adapter.hashUserOp(packed, 1), expectedHashEth);
  assert.equal(erc7579V07Adapter.hashUserOp(packed, 42161), expectedHashArb);
  assert.notEqual(expectedHashEth, expectedHashArb);

  // Signature is NOT covered by userOpHash
  assert.equal(erc7579V07Adapter.hashUserOp({ ...packed, signature: '0x' + 'ff'.repeat(65) }, 1), expectedHashEth);

  const handleOpsData = erc7579V07Adapter.encodeHandleOps(packed, OWNER);
  assert.equal(handleOpsData.slice(0, 10), '0x765e827f');
});

test('erc7579-v07 single and batch execute encode/decode round-trips and strict ABI validation', () => {
  const singleData = encodeTransfer(RECIPIENT, 5_000_000n);
  const singleCd = erc7579V07Adapter.encodeExecute(TOKEN, 0n, singleData);
  const singleDecoded = erc7579V07Adapter.decodeCallData(singleCd);
  assert.equal(singleDecoded.kind, 'execute');
  assert.equal(singleDecoded.standard, 'erc7579');
  assert.equal(singleDecoded.callType, 'single');
  assert.equal(singleDecoded.execType, 'default');
  assert.equal(singleDecoded.mode, encodeMode({ callType: CALLTYPE_SINGLE }));
  assert.equal(singleDecoded.calls.length, 1);
  assert.equal(singleDecoded.calls[0].to, TOKEN.toLowerCase());
  assert.equal(singleDecoded.calls[0].value, 0n);
  assert.equal(singleDecoded.calls[0].data, singleData);

  const batchCalls = [
    { to: RECIPIENT, value: 10n ** 16n, data: '0x' },
    { to: TOKEN, value: 0n, data: singleData },
  ];
  const batchCd = erc7579V07Adapter.encodeExecuteBatch(batchCalls, { execType: EXECTYPE_TRY });
  const batchDecoded = erc7579V07Adapter.decodeCallData(batchCd);
  assert.equal(batchDecoded.kind, 'executeBatch');
  assert.equal(batchDecoded.standard, 'erc7579');
  assert.equal(batchDecoded.callType, 'batch');
  assert.equal(batchDecoded.execType, 'try');
  assert.equal(batchDecoded.mode, encodeMode({ callType: CALLTYPE_BATCH, execType: EXECTYPE_TRY }));
  assert.equal(batchDecoded.calls.length, 2);
  assert.equal(batchDecoded.calls[0].to, RECIPIENT.toLowerCase());
  assert.equal(batchDecoded.calls[0].value, 10n ** 16n);
  assert.equal(batchDecoded.calls[0].data, '0x');
  assert.equal(batchDecoded.calls[1].to, TOKEN.toLowerCase());
  assert.equal(batchDecoded.calls[1].value, 0n);
  assert.equal(batchDecoded.calls[1].data, singleData);

  // Strict ABI rejection: trailing bytes
  assert.throws(() => erc7579V07Adapter.decodeCallData(singleCd + '00'.repeat(32)), /trailing bytes/);
  // Strict ABI rejection: unsupported callType
  const badModeCd = '0x' + ERC7579_EXECUTE_SEL + 'aa' + singleCd.slice(12);
  assert.throws(() => erc7579V07Adapter.decodeCallData(badModeCd), /unsupported ERC-7579 callType/);
  // Strict ABI rejection: non-zero padding byte at end of singleCd
  const dirtyPadCd = singleCd.slice(0, -2) + '01';
  assert.throws(() => erc7579V07Adapter.decodeCallData(dirtyPadCd), /non-zero bytes padding/);
});

test('erc7579-v07 spend-limit hook module installation & uninstallation (type 4 Hook)', () => {
  const installCd = encodeInstallSpendLimitHook({
    hook: HOOK,
    token: TOKEN,
    limitWei: 500_000_000n,
    windowSeconds: 86400,
    allowedRecipients: [RECIPIENT, OWNER],
  });
  assert.equal(installCd.slice(2, 10), INSTALL_MODULE_SEL);
  const decoded = erc7579V07Adapter.decodeCallData(installCd);
  assert.equal(decoded.kind, 'installModule');
  assert.equal(decoded.moduleTypeId, ERC7579_MODULE_TYPE.HOOK);
  assert.equal(decoded.module, HOOK.toLowerCase());
  // Verify initData layout: token(32) | limitWei(32) | windowSeconds(32) | offset=0x80(32) | len=2(32) | r0(32) | r1(32)
  const initHex = decoded.data.slice(2);
  assert.equal(initHex.slice(0, 64), addrWord(TOKEN));
  assert.equal(BigInt('0x' + initHex.slice(64, 128)), 500_000_000n);
  assert.equal(BigInt('0x' + initHex.slice(128, 192)), 86400n);
  assert.equal(BigInt('0x' + initHex.slice(192, 256)), 128n);
  assert.equal(BigInt('0x' + initHex.slice(256, 320)), 2n);
  assert.equal(initHex.slice(320, 384), addrWord(RECIPIENT));
  assert.equal(initHex.slice(384, 448), addrWord(OWNER));

  const uninstallCd = encodeUninstallSpendLimitHook({ hook: HOOK });
  assert.equal(uninstallCd.slice(2, 10), UNINSTALL_MODULE_SEL);
  const uDecoded = erc7579V07Adapter.decodeCallData(uninstallCd);
  assert.equal(uDecoded.kind, 'uninstallModule');
  assert.equal(uDecoded.moduleTypeId, 4);
  assert.equal(uDecoded.module, HOOK.toLowerCase());

  // Validation guards
  assert.throws(() => encodeInstallSpendLimitHook({ hook: ZERO_ADDR, limitWei: 1n, windowSeconds: 60 }), /zero address/);
  assert.throws(() => encodeInstallSpendLimitHook({ hook: HOOK, limitWei: 0n, windowSeconds: 60 }), /greater than zero/);
  assert.throws(() => encodeInstallSpendLimitHook({ hook: HOOK, limitWei: 1n, windowSeconds: 0 }), /greater than zero/);
});

test('erc7579-v07 timelocked guardian social recovery module & lifecycle calldata (type 1 Validator)', () => {
  const installCd = encodeInstallGuardianRecovery({
    validator: VALIDATOR,
    guardians: [GUARDIAN_1, GUARDIAN_2, GUARDIAN_3],
    threshold: 2,
    timelockSeconds: 48 * 3600,
  });
  const decoded = erc7579V07Adapter.decodeCallData(installCd);
  assert.equal(decoded.kind, 'installModule');
  assert.equal(decoded.moduleTypeId, ERC7579_MODULE_TYPE.VALIDATOR);
  assert.equal(decoded.module, VALIDATOR.toLowerCase());
  // Verify initData layout: offset=0x60(32) | threshold=2(32) | timelock=172800(32) | len=3(32) | g0 | g1 | g2
  const initHex = decoded.data.slice(2);
  assert.equal(BigInt('0x' + initHex.slice(0, 64)), 96n);
  assert.equal(BigInt('0x' + initHex.slice(64, 128)), 2n);
  assert.equal(BigInt('0x' + initHex.slice(128, 192)), BigInt(48 * 3600));
  assert.equal(BigInt('0x' + initHex.slice(192, 256)), 3n);
  assert.equal(initHex.slice(256, 320), addrWord(GUARDIAN_1));
  assert.equal(initHex.slice(320, 384), addrWord(GUARDIAN_2));
  assert.equal(initHex.slice(384, 448), addrWord(GUARDIAN_3));

  const uninstallCd = encodeUninstallGuardianRecovery({ validator: VALIDATOR });
  const uDecoded = erc7579V07Adapter.decodeCallData(uninstallCd);
  assert.equal(uDecoded.kind, 'uninstallModule');
  assert.equal(uDecoded.moduleTypeId, 1);
  assert.equal(uDecoded.module, VALIDATOR.toLowerCase());

  const recoveryId = '0x' + 'ab'.repeat(32);
  assert.equal(
    encodeInitiateRecovery({ newOwner: OWNER, nonce: 1n }),
    '0x' + INITIATE_RECOVERY_SEL + addrWord(OWNER) + u256(1n),
  );
  assert.equal(encodeApproveRecovery({ recoveryId }), '0x' + APPROVE_RECOVERY_SEL + 'ab'.repeat(32));
  assert.equal(encodeExecuteRecovery({ recoveryId }), '0x' + EXECUTE_RECOVERY_SEL + 'ab'.repeat(32));
  assert.equal(encodeCancelRecovery({ recoveryId }), '0x' + CANCEL_RECOVERY_SEL + 'ab'.repeat(32));

  // Validation guards
  assert.throws(
    () => encodeInstallGuardianRecovery({ validator: VALIDATOR, guardians: [GUARDIAN_1, GUARDIAN_1], threshold: 1 }),
    /Duplicate guardian/,
  );
  assert.throws(
    () => encodeInstallGuardianRecovery({ validator: VALIDATOR, guardians: [GUARDIAN_1], threshold: 2 }),
    /threshold must be between 1 and 1/,
  );
  assert.throws(
    () => encodeInstallGuardianRecovery({ validator: VALIDATOR, guardians: [GUARDIAN_1], threshold: 1, timelockSeconds: 60 }),
    /at least 3600/,
  );

  // ERC-7579 session enable/disable
  const sessEnable = erc7579V07Adapter.encodeSessionEnable({
    validator: VALIDATOR,
    sessionKey: SESSION_KEY,
    validAfter: 1000,
    validUntil: 5000,
  });
  const seDec = erc7579V07Adapter.decodeCallData(sessEnable);
  assert.equal(seDec.kind, 'installModule');
  assert.equal(seDec.moduleTypeId, 1);
  const sessDisable = erc7579V07Adapter.encodeSessionDisable({ validator: VALIDATOR, sessionKey: SESSION_KEY });
  const sdDec = erc7579V07Adapter.decodeCallData(sessDisable);
  assert.equal(sdDec.kind, 'uninstallModule');
  assert.equal(sdDec.moduleTypeId, 1);
});

test('Adapter registry defaults to kernel-v2, auto-detects v0.7, and routes MCP tools cleanly', async () => {
  assert.equal(DEFAULT_ACCOUNT_VERSION, 'kernel-v2');
  assert.deepEqual([...ACCOUNT_VERSIONS], ['kernel-v2', 'erc7579-v07']);
  assert.equal(getAdapter(), kernelV2Adapter);
  assert.equal(getAdapter('v1'), kernelV2Adapter);
  assert.equal(getAdapter('erc7579-v07'), erc7579V07Adapter);
  assert.equal(getAdapter('kernel-v3'), erc7579V07Adapter);
  assert.equal(normalizeAccountVersion('0.7'), 'erc7579-v07');
  for (const name of ['unknown-aa', 'constructor', '__proto__']) {
    assert.throws(() => getAdapter(name), /Unsupported account_version/);
  }
  assert.equal(listAdapters().length, 2);

  const v07Cd = erc7579V07Adapter.encodeExecute(RECIPIENT, 10n ** 15n, '0x');
  const v06Cd = kernelV2Adapter.encodeExecute(RECIPIENT, 10n ** 15n, '0x');
  assert.equal(detectAdapterFromCallData(v07Cd), erc7579V07Adapter);
  assert.equal(detectAdapterFromCallData(v06Cd), kernelV2Adapter);

  const packedOp = erc7579V07Adapter.packUserOp({
    sender: SENDER,
    nonce: 2n,
    initCode: '0x',
    callData: v07Cd,
    verificationGasLimit: 300000n,
    callGasLimit: 200000n,
    preVerificationGas: 80000n,
    maxPriorityFeePerGas: 10n ** 9n,
    maxFeePerGas: 2n * 10n ** 9n,
    paymasterAndData: '0x',
    signature: '0x',
  });
  assert.equal(detectAdapterFromUserOp(packedOp), erc7579V07Adapter);

  // explain_userop auto-detects PackedUserOperation v0.7 without requiring account_version
  const explainText = await callTool('explain_userop', {
    userOp: {
      ...packedOp,
      nonce: '0x2',
      preVerificationGas: '0x13880',
    },
  });
  assert.match(explainText, /PackedUserOperation v0\.7/);
  assert.match(explainText, /ERC-7579 execute \(single, execType default\)/);

  // explain_userop auto-detects ERC-7579 installModule (spend-limit hook)
  const hookExplain = await callTool('explain_userop', {
    callData: encodeInstallSpendLimitHook({ hook: HOOK, limitWei: 10n ** 18n, windowSeconds: 3600 }),
  });
  assert.match(hookExplain, /ERC-7579 installModule \(moduleTypeId 4/);

  // End-to-end resolve_account + prepare_userop with account_version: 'erc7579-v07' on Arbitrum (42161)
  const rpcServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (!body) {
        res.writeHead(400);
        res.end();
        return;
      }
      const { id, method } = JSON.parse(body);
      let result = '0x0';
      if (method === 'eth_chainId') result = '0xa4b1'; // 42161 Arbitrum
      else if (method === 'eth_getBalance') result = '0x' + (5n * 10n ** 18n).toString(16);
      else if (method === 'eth_getCode') result = '0x6000';
      else if (method === 'eth_call') result = '0x' + '0'.repeat(64);
      else if (method === 'eth_getBlockByNumber') result = { baseFeePerGas: '0x5f5e100' }; // 0.1 gwei
      else if (method === 'eth_getLogs') result = [];
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    });
  });
  await new Promise((r) => rpcServer.listen(0, '127.0.0.1', r));
  const rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;
  try {
    const resolved = await callTool('resolve_account', {
      eoa: OWNER,
      account: SENDER,
      chain: 'arbitrum',
      account_version: 'erc7579-v07',
      rpc: rpcUrl,
    });
    assert.match(resolved, /ERC-7579 \/ Kernel v3 account on Arbitrum \(chain 42161\)/);
    assert.match(resolved, new RegExp(ENTRY_POINT_V07));

    const prepared = await callTool('prepare_userop', {
      eoa: OWNER,
      account: SENDER,
      chain: 42161,
      account_version: 'erc7579-v07',
      rpc: rpcUrl,
      calls: [{ to: RECIPIENT, value: '0.01', data: '0x' }],
    });
    assert.match(prepared, /PackedUserOperation v0\.7 draft — .* on Arbitrum/);
    assert.match(prepared, /accountGasLimits/);
    assert.match(prepared, /gasFees/);
    assert.match(prepared, /handleOps \(v0\.7\)/);
  } finally {
    await new Promise((r) => rpcServer.close(r));
  }
});
