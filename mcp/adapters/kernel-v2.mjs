import {
  ACCOUNT_FACTORY,
  ECDSA_VALIDATOR,
  ENTRY_POINT,
  KERNEL_FACTORY,
  KERNEL_IMPL,
  SESSION_KEY_VALIDATOR,
  encodeBalanceOf,
  encodeExecute as kernelEncodeExecute,
  encodeExecuteBatch as kernelEncodeExecuteBatch,
  encodeGetNonce as kernelEncodeGetNonce,
  encodeHandleOps as kernelEncodeHandleOps,
  encodeSessionDisableKey,
  encodeSessionEnableData,
  hashUserOp as kernelHashUserOp,
  isAddress,
  requiredPrefund,
} from '../../onchain-ui/kernel.mjs';
import { readAccount, readAccountAt } from '../../onchain-ui/account.mjs';
import { decodeCallData as kernelDecodeCallData } from '../tools-decode.mjs';

const strip = (h) => String(h || '').replace(/^0x/i, '').toLowerCase();

function needAddress(v, label) {
  const a = String(v || '').trim();
  if (!isAddress(a)) throw new Error(`Enter a valid ${label} address (0x + 40 hex).`);
  return a;
}

function needHex(v, label) {
  const s = String(v || '0x').trim();
  if (!/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`${label} must be 0x-hex.`);
  return s;
}

function toBigIntField(v, label) {
  if (v == null || v === '') return 0n;
  if (typeof v === 'number' && !Number.isSafeInteger(v)) {
    throw new Error(`${label} is not an exact integer. Pass a hex string or BigInt.`);
  }
  try {
    const n = BigInt(v);
    if (n < 0n) throw new Error(`${label} must be non-negative.`);
    return n;
  } catch (e) {
    if (e && /non-negative/.test(e.message || '')) throw e;
    throw new Error(`${label} must be a number, BigInt, or hex string.`);
  }
}

export async function resolveAccount(eoa, opts = {}) {
  const owner = needAddress(eoa, 'owner EOA');
  const res = opts.rpcUrl ? await readAccountAt(owner, opts.rpcUrl) : await readAccount(owner);
  return {
    version: 'kernel-v2',
    entryPoint: ENTRY_POINT,
    entryPointVersion: '0.6',
    ...res,
  };
}

export function encodeExecute(to, value = 0n, data = '0x') {
  return kernelEncodeExecute(needAddress(to, 'to'), toBigIntField(value, 'value'), needHex(data || '0x', 'data'));
}

export function encodeExecuteBatch(calls) {
  if (!Array.isArray(calls) || !calls.length) {
    throw new Error('calls must be a non-empty array.');
  }
  const normalized = calls.map((c, i) => ({
    to: needAddress(c && c.to, `calls[${i}].to`),
    value: toBigIntField(c && c.value, `calls[${i}].value`),
    data: needHex((c && c.data) || '0x', `calls[${i}].data`),
  }));
  return kernelEncodeExecuteBatch(normalized);
}

export function packUserOp(op) {
  if (!op || typeof op !== 'object' || Array.isArray(op)) {
    throw new Error('userOp must be an object.');
  }
  return {
    sender: needAddress(op.sender, 'sender'),
    nonce: toBigIntField(op.nonce, 'nonce'),
    initCode: needHex(op.initCode || '0x', 'initCode'),
    callData: needHex(op.callData, 'callData'),
    callGasLimit: toBigIntField(op.callGasLimit, 'callGasLimit'),
    verificationGasLimit: toBigIntField(op.verificationGasLimit, 'verificationGasLimit'),
    preVerificationGas: toBigIntField(op.preVerificationGas, 'preVerificationGas'),
    maxFeePerGas: toBigIntField(op.maxFeePerGas, 'maxFeePerGas'),
    maxPriorityFeePerGas: toBigIntField(op.maxPriorityFeePerGas, 'maxPriorityFeePerGas'),
    paymasterAndData: needHex(op.paymasterAndData || '0x', 'paymasterAndData'),
    signature: needHex(op.signature || '0x', 'signature'),
  };
}

export function hashUserOp(op, chainId, entryPoint = ENTRY_POINT) {
  const packed = packUserOp(op);
  return kernelHashUserOp(packed, chainId, entryPoint);
}

export function decodeCallData(callData) {
  needHex(callData, 'callData');
  return kernelDecodeCallData(callData);
}

export function encodeSessionEnable(params) {
  if (!params || typeof params !== 'object') {
    throw new Error('session enable params must be an object.');
  }
  return encodeSessionEnableData({
    sessionKey: needAddress(params.sessionKey, 'sessionKey'),
    merkleRoot: params.merkleRoot || '0x' + '00'.repeat(32),
    validAfter: params.validAfter ?? 0,
    validUntil: params.validUntil ?? 0xfffffffffffe,
    paymaster: params.paymaster || '0x0000000000000000000000000000000000000000',
    nonce: params.nonce ?? 1n,
  });
}

export function encodeSessionDisableCall(sessionKey) {
  const body = strip(encodeSessionDisableKey(needAddress(sessionKey, 'sessionKey')));
  const pad = (64 - (body.length % 64)) % 64;
  return (
    '0x8fc925aa' +
    BigInt(32).toString(16).padStart(64, '0') +
    BigInt(body.length / 2).toString(16).padStart(64, '0') +
    body +
    '0'.repeat(pad)
  );
}

export function encodeSessionDisable(sessionKey, opts = {}) {
  const raw = encodeSessionDisableCall(sessionKey);
  if (opts && opts.wrapExecute === false) return raw;
  return encodeExecute(SESSION_KEY_VALIDATOR, 0n, raw);
}

export function encodeHandleOps(op, beneficiary) {
  return kernelEncodeHandleOps(packUserOp(op), needAddress(beneficiary, 'beneficiary'));
}

export function encodeGetNonce(sender) {
  return kernelEncodeGetNonce(needAddress(sender, 'sender'));
}

export const kernelV2Adapter = Object.freeze({
  id: 'kernel-v2',
  name: 'Kernel 0.2.x (EntryPoint v0.6)',
  entryPoint: ENTRY_POINT,
  entryPointVersion: '0.6',
  accountFactory: ACCOUNT_FACTORY,
  legacyFactory: KERNEL_FACTORY,
  kernelImpl: KERNEL_IMPL,
  ecdsaValidator: ECDSA_VALIDATOR,
  sessionValidator: SESSION_KEY_VALIDATOR,
  resolveAccount,
  encodeExecute,
  encodeExecuteBatch,
  packUserOp,
  hashUserOp,
  decodeCallData,
  encodeSessionEnable,
  encodeSessionDisable,
  encodeHandleOps,
  encodeGetNonce,
  encodeBalanceOf,
  requiredPrefund,
});

export default kernelV2Adapter;
