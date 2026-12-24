import { ZERO_ADDR, encodeBalanceOf, hasCode, isAddress, requiredPrefund } from '../../onchain-ui/kernel.mjs';
import { getRpcUrl, jrpc } from '../../onchain-ui/rpc.mjs';
import { word } from '../../onchain-ui/util.mjs';
import { keccak256 } from '../eth-crypto.mjs';
import {
  compilePolicyToSessionPerms,
  encodeBatchProof,
  encodePermissionProof,
  sessionMerkle,
} from '../session-merkle.mjs';

export const ENTRY_POINT_V07 = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
export const KERNEL_V3_FACTORY = '0x2577507b78c2008Ff367261CB6285d44ba5eF2E9';

export const ERC7579_MODULE_TYPE = Object.freeze({
  VALIDATOR: 1,
  EXECUTOR: 2,
  FALLBACK: 3,
  HOOK: 4,
});

export const CALLTYPE_SINGLE = '00';
export const CALLTYPE_BATCH = '01';
export const CALLTYPE_STATIC = 'fe';
export const CALLTYPE_DELEGATECALL = 'ff';

export const EXECTYPE_DEFAULT = '00';
export const EXECTYPE_TRY = '01';

const MAX_U128 = (1n << 128n) - 1n;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_U48 = (1n << 48n) - 1n;
const MAX_U192 = (1n << 192n) - 1n;
const MAX_BATCH_CALLS = 256n;
const ZERO_ADDR_PREFIX = '0'.repeat(24);
const MIN_RECOVERY_TIMELOCK_SEC = 3600;
const DEFAULT_RECOVERY_TIMELOCK_SEC = 48 * 3600;

function selectorOf(sig) {
  return keccak256(Buffer.from(sig)).slice(2, 10);
}

export const ERC7579_EXECUTE_SEL = selectorOf('execute(bytes32,bytes)');
export const INSTALL_MODULE_SEL = selectorOf('installModule(uint256,address,bytes)');
export const UNINSTALL_MODULE_SEL = selectorOf('uninstallModule(uint256,address,bytes)');
export const IS_MODULE_INSTALLED_SEL = selectorOf('isModuleInstalled(uint256,address,bytes)');
export const HANDLE_OPS_V07_SEL = selectorOf(
  'handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)',
);
export const GET_USER_OP_HASH_V07_SEL = selectorOf(
  'getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))',
);
export const GET_NONCE_V07_SEL = selectorOf('getNonce(address,uint192)');
export const INITIATE_RECOVERY_SEL = selectorOf('initiateRecovery(address,uint256)');
export const APPROVE_RECOVERY_SEL = selectorOf('approveRecovery(bytes32)');
export const EXECUTE_RECOVERY_SEL = selectorOf('executeRecovery(bytes32)');
export const CANCEL_RECOVERY_SEL = selectorOf('cancelRecovery(bytes32)');

// Blacksmith V2 SpendHook (src/v2/BlacksmithSpendHook.sol)
export const SET_SPEND_LIMIT_SEL = selectorOf('setSpendLimit(address,uint128,uint64)');
export const REMOVE_SPEND_LIMIT_SEL = selectorOf('removeSpendLimit(address)');
export const SET_RECIPIENT_ALLOWED_SEL = selectorOf('setRecipientAllowed(address,bool)');
export const SET_RECIPIENT_ALLOWLIST_ENABLED_SEL = selectorOf('setRecipientAllowlistEnabled(bool)');
export const SET_TARGET_SELECTOR_ALLOWED_SEL = selectorOf('setTargetSelectorAllowed(address,bytes4,bool)');
export const SET_TARGET_SELECTOR_ALLOWLIST_ENABLED_SEL = selectorOf('setTargetSelectorAllowlistEnabled(bool)');
export const SET_HOOK_PAUSED_SEL = selectorOf('setPaused(bool)');
export const REMAINING_BUDGET_SEL = selectorOf('remainingBudget(address,address)');

// Blacksmith V2 SessionValidator (src/v2/BlacksmithSessionValidator.sol)
export const ENABLE_SESSION_SEL = selectorOf('enableSession(address,bytes32,uint48,uint48)');
export const DISABLE_SESSION_SEL = selectorOf('disableSession(address)');
export const BUMP_EPOCH_SEL = selectorOf('bumpEpoch()');
export const ACCOUNT_EPOCH_SEL = selectorOf('accountEpoch(address)');
export const IS_SESSION_ACTIVE_SEL = selectorOf('isSessionActive(address,address)');

function strip(h) {
  return String(h || '')
    .replace(/^0x/i, '')
    .toLowerCase();
}

function needAddress(v, label) {
  const a = String(v || '').trim();
  if (!isAddress(a)) throw new Error(`Enter a valid ${label} address (0x + 40 hex).`);
  return a;
}

function needNonZeroAddress(v, label) {
  const a = needAddress(v, label);
  if (a.toLowerCase() === ZERO_ADDR) throw new Error(`${label} must not be the zero address.`);
  return a;
}

function needHex(v, label) {
  const s = String(v || '0x').trim();
  if (!/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`${label} must be 0x-hex.`);
  return s;
}

function needBytes32(v, label) {
  const h = strip(needHex(v, label));
  if (h.length !== 64) throw new Error(`${label} must be 32 bytes (0x + 64 hex).`);
  return '0x' + h;
}

function toBigIntField(v, label, max = null) {
  if (v == null || v === '') return 0n;
  if (typeof v === 'number' && !Number.isSafeInteger(v)) {
    throw new Error(`${label} is not an exact integer. Pass a hex string or BigInt.`);
  }
  let n;
  try {
    n = BigInt(v);
  } catch {
    throw new Error(`${label} must be a number, BigInt, or hex string.`);
  }
  if (n < 0n) throw new Error(`${label} must be non-negative.`);
  if (max != null && n > max) throw new Error(`${label} exceeds maximum (${max}).`);
  return n;
}

function u256(n) {
  return BigInt(n).toString(16).padStart(64, '0');
}

function u128(n, label) {
  return toBigIntField(n, label, MAX_U128).toString(16).padStart(32, '0');
}

function addrWord(a) {
  return strip(a).padStart(64, '0');
}

function boolWord(v) {
  return u256(v ? 1n : 0n);
}

function bytes4Word(sel, label = 'selector') {
  const s = strip(needHex(sel, label));
  if (s.length !== 8) throw new Error(`${label} must be 4 bytes (0x + 8 hex).`);
  return s.padEnd(64, '0');
}

function encodeBytes(hex) {
  const s = strip(hex);
  const len = s.length / 2;
  const padded = s.padEnd(Math.ceil(len / 32) * 64 || 0, '0');
  return u256(len) + padded;
}

function encodeAddressArray(addrs) {
  return u256(addrs.length) + addrs.map((a) => addrWord(a)).join('');
}

function readWord(hex, charOffset, errMsg) {
  if (charOffset < 0 || charOffset + 64 > hex.length) {
    throw new Error(errMsg);
  }
  return hex.slice(charOffset, charOffset + 64);
}

function readCleanAddress(wordHex, label) {
  if (wordHex.length !== 64) {
    throw new Error(`truncated ${label} address word.`);
  }
  if (wordHex.slice(0, 24) !== ZERO_ADDR_PREFIX) {
    throw new Error(`${label} has non-zero upper bits in address word.`);
  }
  return '0x' + wordHex.slice(24);
}

function checkZeroPadding(hex, dataEndChar, paddedEndChar, label) {
  if (paddedEndChar > hex.length) {
    throw new Error(`truncated ${label} callData: missing ABI padding bytes.`);
  }
  for (let i = dataEndChar; i < paddedEndChar; i++) {
    if (hex[i] !== '0') {
      throw new Error(`non-canonical ${label} callData: non-zero bytes padding.`);
    }
  }
}

export function encodeMode({
  callType = CALLTYPE_SINGLE,
  execType = EXECTYPE_DEFAULT,
  modeSelector = '00000000',
  modePayload = '00'.repeat(22),
} = {}) {
  const ct = strip(callType);
  const et = strip(execType);
  const ms = strip(modeSelector);
  const mp = strip(modePayload);
  if (ct.length !== 2) throw new Error('callType must be 1 byte.');
  if (et.length !== 2) throw new Error('execType must be 1 byte.');
  if (ms.length !== 8) throw new Error('modeSelector must be 4 bytes.');
  if (mp.length !== 44) throw new Error('modePayload must be 22 bytes.');
  return '0x' + ct + et + '00000000' + ms + mp;
}

export function packAccountGasLimits(verificationGasLimit, callGasLimit) {
  return '0x' + u128(verificationGasLimit, 'verificationGasLimit') + u128(callGasLimit, 'callGasLimit');
}

export function unpackAccountGasLimits(accountGasLimits) {
  const h = strip(needBytes32(accountGasLimits, 'accountGasLimits'));
  return {
    verificationGasLimit: BigInt('0x' + h.slice(0, 32)),
    callGasLimit: BigInt('0x' + h.slice(32, 64)),
  };
}

export function packGasFees(maxPriorityFeePerGas, maxFeePerGas) {
  return '0x' + u128(maxPriorityFeePerGas, 'maxPriorityFeePerGas') + u128(maxFeePerGas, 'maxFeePerGas');
}

export function unpackGasFees(gasFees) {
  const h = strip(needBytes32(gasFees, 'gasFees'));
  return {
    maxPriorityFeePerGas: BigInt('0x' + h.slice(0, 32)),
    maxFeePerGas: BigInt('0x' + h.slice(32, 64)),
  };
}

export function packInitCode(factory, factoryData = '0x') {
  if (!factory || String(factory).trim().toLowerCase() === ZERO_ADDR) return '0x';
  const f = strip(needAddress(factory, 'factory'));
  const d = strip(needHex(factoryData || '0x', 'factoryData'));
  return '0x' + f + d;
}

export function packPaymasterAndData({
  paymaster,
  paymasterVerificationGasLimit = 0n,
  paymasterPostOpGasLimit = 0n,
  paymasterData = '0x',
} = {}) {
  if (!paymaster || String(paymaster).trim().toLowerCase() === ZERO_ADDR) return '0x';
  const pm = strip(needAddress(paymaster, 'paymaster'));
  const vgl = u128(paymasterVerificationGasLimit, 'paymasterVerificationGasLimit');
  const pgl = u128(paymasterPostOpGasLimit, 'paymasterPostOpGasLimit');
  const pd = strip(needHex(paymasterData || '0x', 'paymasterData'));
  return '0x' + pm + vgl + pgl + pd;
}

export function packUserOp(op) {
  if (!op || typeof op !== 'object' || Array.isArray(op)) {
    throw new Error('userOp must be an object.');
  }
  const sender = needAddress(op.sender, 'sender');
  const nonce = toBigIntField(op.nonce, 'nonce');
  const initCode =
    op.initCode !== undefined
      ? needHex(op.initCode || '0x', 'initCode')
      : packInitCode(op.factory, op.factoryData);
  const callData = needHex(op.callData, 'callData');
  const accountGasLimits =
    op.accountGasLimits !== undefined
      ? needBytes32(op.accountGasLimits, 'accountGasLimits')
      : packAccountGasLimits(op.verificationGasLimit ?? 0n, op.callGasLimit ?? 0n);
  const preVerificationGas = toBigIntField(op.preVerificationGas, 'preVerificationGas');
  const gasFees =
    op.gasFees !== undefined
      ? needBytes32(op.gasFees, 'gasFees')
      : packGasFees(op.maxPriorityFeePerGas ?? 0n, op.maxFeePerGas ?? 0n);
  const paymasterAndData =
    op.paymasterAndData !== undefined
      ? needHex(op.paymasterAndData || '0x', 'paymasterAndData')
      : packPaymasterAndData({
          paymaster: op.paymaster,
          paymasterVerificationGasLimit: op.paymasterVerificationGasLimit,
          paymasterPostOpGasLimit: op.paymasterPostOpGasLimit,
          paymasterData: op.paymasterData,
        });
  const signature = needHex(op.signature || '0x', 'signature');

  return {
    sender,
    nonce,
    initCode,
    callData,
    accountGasLimits,
    preVerificationGas,
    gasFees,
    paymasterAndData,
    signature,
  };
}

export function unpackUserOp(op) {
  const packed = packUserOp(op);
  const { verificationGasLimit, callGasLimit } = unpackAccountGasLimits(packed.accountGasLimits);
  const { maxPriorityFeePerGas, maxFeePerGas } = unpackGasFees(packed.gasFees);
  return {
    ...packed,
    verificationGasLimit,
    callGasLimit,
    maxPriorityFeePerGas,
    maxFeePerGas,
  };
}

/**
 * EntryPoint v0.7 getUserOpHash(PackedUserOperation):
 *   packHash = keccak256(abi.encode(
 *     sender, nonce, keccak256(initCode), keccak256(callData),
 *     accountGasLimits, preVerificationGas, gasFees, keccak256(paymasterAndData)
 *   ))
 *   userOpHash = keccak256(abi.encode(packHash, entryPoint, chainId))
 */
export function hashUserOp(op, chainId, entryPoint = ENTRY_POINT_V07) {
  const p = packUserOp(op);
  const initHash = strip(keccak256(p.initCode));
  const callHash = strip(keccak256(p.callData));
  const pmHash = strip(keccak256(p.paymasterAndData));
  const encodedPack =
    '0x' +
    addrWord(p.sender) +
    u256(p.nonce) +
    initHash +
    callHash +
    strip(p.accountGasLimits) +
    u256(p.preVerificationGas) +
    strip(p.gasFees) +
    pmHash;
  const packHash = strip(keccak256(encodedPack));
  const ep = addrWord(needAddress(entryPoint, 'entryPoint'));
  return keccak256('0x' + packHash + ep + u256(toBigIntField(chainId, 'chainId')));
}

function encodePackedUserOpTuple(op) {
  const p = packUserOp(op);
  const initCode = strip(p.initCode);
  const callData = strip(p.callData);
  const pm = strip(p.paymasterAndData);
  const sig = strip(p.signature);
  const staticSize = 9 * 32;
  let offset = staticSize;
  const chunks = [];
  function pushBytes(s) {
    const enc = encodeBytes(s);
    chunks.push({ off: offset, enc });
    offset += enc.length / 2;
    return chunks.length - 1;
  }
  const iInit = pushBytes(initCode);
  const iCall = pushBytes(callData);
  const iPm = pushBytes(pm);
  const iSig = pushBytes(sig);
  const head =
    addrWord(p.sender) +
    u256(p.nonce) +
    u256(chunks[iInit].off) +
    u256(chunks[iCall].off) +
    strip(p.accountGasLimits) +
    u256(p.preVerificationGas) +
    strip(p.gasFees) +
    u256(chunks[iPm].off) +
    u256(chunks[iSig].off);
  return head + chunks.map((c) => c.enc).join('');
}

export function encodeGetUserOpHash(op) {
  const tuple = encodePackedUserOpTuple(op);
  return '0x' + GET_USER_OP_HASH_V07_SEL + u256(32) + tuple;
}

export function encodeHandleOps(op, beneficiary) {
  const tuple = encodePackedUserOpTuple(op);
  const arr = u256(1) + u256(32) + tuple;
  return '0x' + HANDLE_OPS_V07_SEL + u256(64) + addrWord(needAddress(beneficiary, 'beneficiary')) + arr;
}

export function encodeGetNonce(sender, key = 0n) {
  return '0x' + GET_NONCE_V07_SEL + addrWord(needAddress(sender, 'sender')) + u256(toBigIntField(key, 'key', MAX_U192));
}

function encodeErc7579ExecuteRaw(modeHex, executionCalldataHex) {
  const m = strip(needBytes32(modeHex, 'mode'));
  const execData = strip(needHex(executionCalldataHex, 'executionCalldata'));
  return '0x' + ERC7579_EXECUTE_SEL + m + u256(64) + encodeBytes(execData);
}

/** ERC-7579 single execution: executionCalldata = abi.encodePacked(target(20), value(32), callData) */
export function encodeExecute(to, value = 0n, data = '0x', opts = {}) {
  const target = strip(needAddress(to, 'to'));
  const val = u256(toBigIntField(value, 'value'));
  const inner = strip(needHex(data || '0x', 'data'));
  const mode = encodeMode({
    callType: CALLTYPE_SINGLE,
    execType: opts.execType || EXECTYPE_DEFAULT,
    modeSelector: opts.modeSelector || '00000000',
    modePayload: opts.modePayload || '00'.repeat(22),
  });
  return encodeErc7579ExecuteRaw(mode, '0x' + target + val + inner);
}

/** ERC-7579 batch execution: executionCalldata = abi.encode(Execution[]) */
export function encodeExecuteBatch(calls, opts = {}) {
  if (!Array.isArray(calls) || !calls.length) {
    throw new Error('calls must be a non-empty array.');
  }
  let dyn = u256(calls.length);
  let offset = 32 * calls.length;
  const offsetWords = [];
  const encodedCalls = [];
  for (let i = 0; i < calls.length; i++) {
    const c = calls[i];
    const target = needAddress(c && c.to, `calls[${i}].to`);
    const val = toBigIntField(c && c.value, `calls[${i}].value`);
    const dataEnc = encodeBytes(strip(needHex((c && c.data) || '0x', `calls[${i}].data`)));
    offsetWords.push(u256(offset));
    const callEnc = addrWord(target) + u256(val) + u256(96) + dataEnc;
    encodedCalls.push(callEnc);
    offset += callEnc.length / 2;
  }
  dyn += offsetWords.join('') + encodedCalls.join('');
  const executionCalldata = '0x' + u256(32) + dyn;
  const mode = encodeMode({
    callType: CALLTYPE_BATCH,
    execType: opts.execType || EXECTYPE_DEFAULT,
    modeSelector: opts.modeSelector || '00000000',
    modePayload: opts.modePayload || '00'.repeat(22),
  });
  return encodeErc7579ExecuteRaw(mode, executionCalldata);
}

function decodeDynamicBytesArg(body, offsetPos, label) {
  const offBytes = BigInt('0x' + readWord(body, offsetPos, `truncated ${label} callData.`));
  const expectedOff = BigInt((offsetPos + 64) / 2);
  if (offBytes !== expectedOff) {
    throw new Error(`non-canonical ${label} bytes offset 0x${offBytes.toString(16)} (expected 0x${expectedOff.toString(16)}).`);
  }
  const lenPos = Number(offBytes) * 2;
  const lenBytes = BigInt('0x' + readWord(body, lenPos, `truncated ${label} callData.`));
  const dataStart = lenPos + 64;
  if (BigInt(dataStart) + lenBytes * 2n > BigInt(body.length)) {
    throw new Error(`truncated ${label} callData: declared bytes length exceeds body.`);
  }
  const paddedBytes = ((lenBytes + 31n) / 32n) * 32n;
  const paddedEndBig = BigInt(dataStart) + paddedBytes * 2n;
  if (paddedEndBig > BigInt(body.length)) {
    throw new Error(`truncated ${label} callData: declared bytes padding exceeds body.`);
  }
  const dataEnd = dataStart + Number(lenBytes) * 2;
  const paddedEnd = Number(paddedEndBig);
  checkZeroPadding(body, dataEnd, paddedEnd, label);
  if (paddedEnd !== body.length) {
    throw new Error(`non-canonical ${label} callData: unexpected trailing bytes.`);
  }
  return body.slice(dataStart, dataEnd);
}

function decodeErc7579BatchPayload(execHex) {
  if (execHex.length < 128) throw new Error('truncated ERC-7579 batch executionCalldata.');
  const arrOffBytes = BigInt('0x' + readWord(execHex, 0, 'truncated ERC-7579 batch executionCalldata.'));
  if (arrOffBytes !== 0x20n) {
    throw new Error(`non-canonical ERC-7579 batch array offset 0x${arrOffBytes.toString(16)} (expected 0x20).`);
  }
  const countBig = BigInt('0x' + readWord(execHex, 64, 'truncated ERC-7579 batch executionCalldata.'));
  if (countBig > MAX_BATCH_CALLS) {
    throw new Error(`ERC-7579 batch call count ${countBig} exceeds limit ${MAX_BATCH_CALLS}.`);
  }
  const count = Number(countBig);
  const base = 128;
  if (base + count * 64 > execHex.length) {
    throw new Error('truncated ERC-7579 batch executionCalldata.');
  }
  const calls = [];
  let expectedRelBytes = countBig * 32n;
  for (let i = 0; i < count; i++) {
    const relBytes = BigInt('0x' + readWord(execHex, base + i * 64, 'truncated ERC-7579 batch executionCalldata.'));
    if (BigInt(base) + relBytes * 2n + 192n > BigInt(execHex.length)) {
      throw new Error('truncated ERC-7579 batch executionCalldata.');
    }
    if (relBytes !== expectedRelBytes) {
      throw new Error(
        `non-canonical or aliased ERC-7579 batch element ${i} offset 0x${relBytes.toString(16)} (expected 0x${expectedRelBytes.toString(16)}).`,
      );
    }
    const cs = base + Number(relBytes) * 2;
    const to = readCleanAddress(execHex.slice(cs, cs + 64), `erc7579.batch[${i}].target`);
    const value = BigInt('0x' + execHex.slice(cs + 64, cs + 128));
    const dOffBytes = BigInt('0x' + execHex.slice(cs + 128, cs + 192));
    if (dOffBytes !== 0x60n) {
      throw new Error(`non-canonical ERC-7579 batch[${i}] callData offset 0x${dOffBytes.toString(16)} (expected 0x60).`);
    }
    const lenPos = cs + 192;
    const lenBytes = BigInt('0x' + readWord(execHex, lenPos, 'truncated ERC-7579 batch executionCalldata.'));
    const dataStart = lenPos + 64;
    if (BigInt(dataStart) + lenBytes * 2n > BigInt(execHex.length)) {
      throw new Error('truncated ERC-7579 batch executionCalldata: declared bytes length exceeds body.');
    }
    const paddedBytes = ((lenBytes + 31n) / 32n) * 32n;
    const paddedEndBig = BigInt(dataStart) + paddedBytes * 2n;
    if (paddedEndBig > BigInt(execHex.length)) {
      throw new Error('truncated ERC-7579 batch executionCalldata: declared bytes padding exceeds body.');
    }
    const dataEnd = dataStart + Number(lenBytes) * 2;
    const paddedEnd = Number(paddedEndBig);
    checkZeroPadding(execHex, dataEnd, paddedEnd, `erc7579.batch[${i}]`);
    calls.push({ to, value, data: '0x' + execHex.slice(dataStart, dataEnd) });
    expectedRelBytes += 96n + 32n + paddedBytes;
  }
  const totalEnd = base + Number(expectedRelBytes) * 2;
  if (totalEnd !== execHex.length) {
    throw new Error('non-canonical ERC-7579 batch executionCalldata: unexpected trailing bytes.');
  }
  return calls;
}

export function decodeCallData(callData) {
  const h = strip(needHex(callData, 'callData'));
  if (h.length < 8) throw new Error('callData is too short.');
  const sel = h.slice(0, 8);
  const body = h.slice(8);

  if (sel === ERC7579_EXECUTE_SEL) {
    if (body.length < 128) throw new Error('truncated ERC-7579 execute callData.');
    const mode = '0x' + body.slice(0, 64);
    const callTypeByte = body.slice(0, 2);
    const execTypeByte = body.slice(2, 4);
    const execHex = decodeDynamicBytesArg(body, 64, 'ERC-7579 execute');

    if (callTypeByte === CALLTYPE_SINGLE) {
      if (execHex.length < 104) {
        throw new Error('truncated ERC-7579 single executionCalldata (need at least 52 bytes: target + value).');
      }
      const to = '0x' + execHex.slice(0, 40);
      const value = BigInt('0x' + execHex.slice(40, 104));
      const data = '0x' + execHex.slice(104);
      return {
        kind: 'execute',
        standard: 'erc7579',
        mode,
        callType: 'single',
        execType: execTypeByte === EXECTYPE_TRY ? 'try' : 'default',
        operation: 0,
        calls: [{ to, value, data }],
      };
    }

    if (callTypeByte === CALLTYPE_BATCH) {
      const calls = decodeErc7579BatchPayload(execHex);
      return {
        kind: 'executeBatch',
        standard: 'erc7579',
        mode,
        callType: 'batch',
        execType: execTypeByte === EXECTYPE_TRY ? 'try' : 'default',
        calls,
      };
    }

    if (callTypeByte === CALLTYPE_DELEGATECALL) {
      if (execHex.length < 40) throw new Error('truncated ERC-7579 delegatecall executionCalldata.');
      return {
        kind: 'execute',
        standard: 'erc7579',
        mode,
        callType: 'delegatecall',
        execType: execTypeByte === EXECTYPE_TRY ? 'try' : 'default',
        operation: 1,
        calls: [{ to: '0x' + execHex.slice(0, 40), value: 0n, data: '0x' + execHex.slice(40) }],
      };
    }

    throw new Error(`unsupported ERC-7579 callType 0x${callTypeByte}.`);
  }

  if (sel === INSTALL_MODULE_SEL || sel === UNINSTALL_MODULE_SEL) {
    const label = sel === INSTALL_MODULE_SEL ? 'installModule' : 'uninstallModule';
    if (body.length < 192) throw new Error(`truncated ${label} callData.`);
    const moduleTypeId = Number(BigInt('0x' + body.slice(0, 64)));
    const module = readCleanAddress(body.slice(64, 128), `${label}.module`);
    const dataHex = decodeDynamicBytesArg(body, 128, label);
    return {
      kind: label,
      standard: 'erc7579',
      moduleTypeId,
      module,
      data: '0x' + dataHex,
      calls: [],
    };
  }

  return { kind: 'other', standard: 'erc7579', selector: '0x' + sel, calls: [] };
}

export function encodeInstallModule(moduleTypeId, module, initData = '0x') {
  const mt = Number(toBigIntField(moduleTypeId, 'moduleTypeId'));
  if (![1, 2, 3, 4].includes(mt)) {
    throw new Error('moduleTypeId must be 1 (Validator), 2 (Executor), 3 (Fallback), or 4 (Hook).');
  }
  const mod = needNonZeroAddress(module, 'module');
  const data = needHex(initData || '0x', 'initData');
  return '0x' + INSTALL_MODULE_SEL + u256(mt) + addrWord(mod) + u256(96) + encodeBytes(data);
}

export function encodeUninstallModule(moduleTypeId, module, deInitData = '0x') {
  const mt = Number(toBigIntField(moduleTypeId, 'moduleTypeId'));
  if (![1, 2, 3, 4].includes(mt)) {
    throw new Error('moduleTypeId must be 1 (Validator), 2 (Executor), 3 (Fallback), or 4 (Hook).');
  }
  const mod = needNonZeroAddress(module, 'module');
  const data = needHex(deInitData || '0x', 'deInitData');
  return '0x' + UNINSTALL_MODULE_SEL + u256(mt) + addrWord(mod) + u256(96) + encodeBytes(data);
}

export function encodeIsModuleInstalled(moduleTypeId, module, additionalContext = '0x') {
  const mt = Number(toBigIntField(moduleTypeId, 'moduleTypeId'));
  const mod = needNonZeroAddress(module, 'module');
  const ctx = needHex(additionalContext || '0x', 'additionalContext');
  return '0x' + IS_MODULE_INSTALLED_SEL + u256(mt) + addrWord(mod) + u256(96) + encodeBytes(ctx);
}

/**
 * On-chain spend-limit Hook (ERC-7579 moduleTypeId = 4).
 * initData = abi.encode(address token, uint256 limitWei, uint64 windowSeconds, address[] allowedRecipients)
 */
export function encodeInstallSpendLimitHook({
  hook,
  token = ZERO_ADDR,
  limitWei,
  windowSeconds,
  allowedRecipients = [],
}) {
  const hookAddr = needNonZeroAddress(hook, 'hook');
  const tokAddr = needAddress(token, 'token');
  const limit = toBigIntField(limitWei, 'limitWei');
  if (limit <= 0n) throw new Error('limitWei must be greater than zero.');
  const win = toBigIntField(windowSeconds, 'windowSeconds', MAX_U64);
  if (win <= 0n) throw new Error('windowSeconds must be greater than zero.');
  if (!Array.isArray(allowedRecipients)) throw new Error('allowedRecipients must be an array.');
  const recipients = allowedRecipients.map((a, i) => needNonZeroAddress(a, `allowedRecipients[${i}]`));

  const initData =
    '0x' +
    addrWord(tokAddr) +
    u256(limit) +
    u256(win) +
    u256(128) +
    encodeAddressArray(recipients);

  return encodeInstallModule(ERC7579_MODULE_TYPE.HOOK, hookAddr, initData);
}

export function encodeUninstallSpendLimitHook({ hook, deInitData = '0x' }) {
  return encodeUninstallModule(ERC7579_MODULE_TYPE.HOOK, hook, deInitData);
}

export function encodeSetSpendLimit({ token = ZERO_ADDR, limitWei, windowSeconds }) {
  const tok = needAddress(token, 'token');
  const limit = toBigIntField(limitWei, 'limitWei', MAX_U128);
  if (limit <= 0n) throw new Error('limitWei must be greater than zero.');
  const win = toBigIntField(windowSeconds, 'windowSeconds', MAX_U64);
  if (win <= 0n) throw new Error('windowSeconds must be greater than zero.');
  return '0x' + SET_SPEND_LIMIT_SEL + addrWord(tok) + u256(limit) + u256(win);
}

export function encodeRemoveSpendLimit({ token = ZERO_ADDR } = {}) {
  return '0x' + REMOVE_SPEND_LIMIT_SEL + addrWord(needAddress(token, 'token'));
}

export function encodeSetRecipientAllowed({ recipient, allowed = true }) {
  return '0x' + SET_RECIPIENT_ALLOWED_SEL + addrWord(needNonZeroAddress(recipient, 'recipient')) + boolWord(allowed);
}

export function encodeSetRecipientAllowlistEnabled({ enabled }) {
  return '0x' + SET_RECIPIENT_ALLOWLIST_ENABLED_SEL + boolWord(enabled);
}

export function encodeSetTargetSelectorAllowed({ target, selector, allowed = true }) {
  const t = needNonZeroAddress(target, 'target');
  const s = bytes4Word(selector, 'selector');
  return '0x' + SET_TARGET_SELECTOR_ALLOWED_SEL + addrWord(t) + s + boolWord(allowed);
}

export function encodeSetTargetSelectorAllowlistEnabled({ enabled }) {
  return '0x' + SET_TARGET_SELECTOR_ALLOWLIST_ENABLED_SEL + boolWord(enabled);
}

export function encodeSetHookPaused({ paused }) {
  return '0x' + SET_HOOK_PAUSED_SEL + boolWord(paused);
}

export function encodeRemainingBudget({ account, token = ZERO_ADDR }) {
  return '0x' + REMAINING_BUDGET_SEL + addrWord(needNonZeroAddress(account, 'account')) + addrWord(needAddress(token, 'token'));
}

/**
 * Build an ERC-7579 execute/executeBatch call targeting `BlacksmithSpendHook` to configure
 * rolling-window limits, recipient allowlists, (target, selector) bounds, and pause state.
 */
export function encodeHookConfigBatch({
  hook,
  limits = [],
  removeLimits = [],
  recipients = [],
  recipientAllowlistEnabled,
  targetSelectors = [],
  targetSelectorAllowlistEnabled,
  paused,
  wrapExecute = true,
}) {
  const hookAddr = needNonZeroAddress(hook, 'hook');
  const calls = [];
  for (const item of limits) {
    calls.push({ to: hookAddr, value: 0n, data: encodeSetSpendLimit(item) });
  }
  for (const tok of removeLimits) {
    calls.push({ to: hookAddr, value: 0n, data: encodeRemoveSpendLimit({ token: tok }) });
  }
  for (const item of recipients) {
    const rec = typeof item === 'string' ? { recipient: item, allowed: true } : item;
    calls.push({ to: hookAddr, value: 0n, data: encodeSetRecipientAllowed(rec) });
  }
  if (recipientAllowlistEnabled !== undefined) {
    calls.push({
      to: hookAddr,
      value: 0n,
      data: encodeSetRecipientAllowlistEnabled({ enabled: Boolean(recipientAllowlistEnabled) }),
    });
  }
  for (const item of targetSelectors) {
    calls.push({ to: hookAddr, value: 0n, data: encodeSetTargetSelectorAllowed(item) });
  }
  if (targetSelectorAllowlistEnabled !== undefined) {
    calls.push({
      to: hookAddr,
      value: 0n,
      data: encodeSetTargetSelectorAllowlistEnabled({ enabled: Boolean(targetSelectorAllowlistEnabled) }),
    });
  }
  if (paused !== undefined) {
    calls.push({ to: hookAddr, value: 0n, data: encodeSetHookPaused({ paused: Boolean(paused) }) });
  }
  if (!calls.length) throw new Error('encodeHookConfigBatch requires at least one configuration action.');
  if (!wrapExecute) return calls;
  return calls.length === 1
    ? encodeExecute(calls[0].to, 0n, calls[0].data)
    : encodeExecuteBatch(calls);
}

/**
 * Timelocked guardian social recovery Validator (ERC-7579 moduleTypeId = 1).
 * initData = abi.encode(address[] guardians, uint256 threshold, uint64 timelockSeconds)
 */
export function encodeInstallGuardianRecovery({
  validator,
  guardians,
  threshold,
  timelockSeconds = DEFAULT_RECOVERY_TIMELOCK_SEC,
}) {
  const valAddr = needNonZeroAddress(validator, 'validator');
  if (!Array.isArray(guardians) || !guardians.length) {
    throw new Error('guardians must be a non-empty array of addresses.');
  }
  const seen = new Set();
  const cleanGuardians = guardians.map((g, i) => {
    const addr = needNonZeroAddress(g, `guardians[${i}]`);
    const low = addr.toLowerCase();
    if (seen.has(low)) throw new Error(`Duplicate guardian address: ${addr}`);
    seen.add(low);
    return addr;
  });
  const thresh = toBigIntField(threshold, 'threshold');
  if (thresh < 1n || thresh > BigInt(cleanGuardians.length)) {
    throw new Error(`threshold must be between 1 and ${cleanGuardians.length}.`);
  }
  const lock = toBigIntField(timelockSeconds, 'timelockSeconds', MAX_U64);
  if (lock < BigInt(MIN_RECOVERY_TIMELOCK_SEC)) {
    throw new Error(`timelockSeconds must be at least ${MIN_RECOVERY_TIMELOCK_SEC} seconds (1 hour).`);
  }

  const initData =
    '0x' +
    u256(96) +
    u256(thresh) +
    u256(lock) +
    encodeAddressArray(cleanGuardians);

  return encodeInstallModule(ERC7579_MODULE_TYPE.VALIDATOR, valAddr, initData);
}

export function encodeUninstallGuardianRecovery({ validator, deInitData = '0x' }) {
  return encodeUninstallModule(ERC7579_MODULE_TYPE.VALIDATOR, validator, deInitData);
}

export function encodeInitiateRecovery({ newOwner, nonce = 0n }) {
  return '0x' + INITIATE_RECOVERY_SEL + addrWord(needNonZeroAddress(newOwner, 'newOwner')) + u256(toBigIntField(nonce, 'nonce'));
}

export function encodeApproveRecovery({ recoveryId }) {
  return '0x' + APPROVE_RECOVERY_SEL + strip(needBytes32(recoveryId, 'recoveryId'));
}

export function encodeExecuteRecovery({ recoveryId }) {
  return '0x' + EXECUTE_RECOVERY_SEL + strip(needBytes32(recoveryId, 'recoveryId'));
}

export function encodeCancelRecovery({ recoveryId }) {
  return '0x' + CANCEL_RECOVERY_SEL + strip(needBytes32(recoveryId, 'recoveryId'));
}

/** ERC-7579 session validator enable (moduleTypeId = 1 Validator). */
export function encodeSessionEnable({
  validator,
  sessionKey,
  merkleRoot = '0x' + '00'.repeat(32),
  validAfter = 0,
  validUntil = 0xfffffffffffe,
  initData,
}) {
  const valAddr = needNonZeroAddress(validator, 'validator');
  if (initData !== undefined) {
    return encodeInstallModule(ERC7579_MODULE_TYPE.VALIDATOR, valAddr, initData);
  }
  const sk = needNonZeroAddress(sessionKey, 'sessionKey');
  const root = needBytes32(merkleRoot, 'merkleRoot');
  const va = toBigIntField(validAfter, 'validAfter', MAX_U48);
  const vu = toBigIntField(validUntil, 'validUntil', MAX_U48);
  if (vu !== 0n && vu <= va) throw new Error('validUntil must be greater than validAfter.');
  const payload = '0x' + addrWord(sk) + strip(root) + u256(va) + u256(vu);
  return encodeInstallModule(ERC7579_MODULE_TYPE.VALIDATOR, valAddr, payload);
}

/** ERC-7579 session validator disable (moduleTypeId = 1 Validator). */
export function encodeSessionDisable({ validator, sessionKey, deInitData }) {
  const valAddr = needNonZeroAddress(validator, 'validator');
  const payload = deInitData !== undefined ? needHex(deInitData, 'deInitData') : '0x' + addrWord(needNonZeroAddress(sessionKey, 'sessionKey'));
  return encodeUninstallModule(ERC7579_MODULE_TYPE.VALIDATOR, valAddr, payload);
}

/** Direct call to BlacksmithSessionValidator.enableSession (when validator is already installed). */
export function encodeEnableSession({
  sessionKey,
  merkleRoot = '0x' + '00'.repeat(32),
  validAfter = 0,
  validUntil = 0xfffffffffffe,
  validator,
  wrapExecute = false,
}) {
  const sk = needNonZeroAddress(sessionKey, 'sessionKey');
  const root = needBytes32(merkleRoot, 'merkleRoot');
  const va = toBigIntField(validAfter, 'validAfter', MAX_U48);
  const vu = toBigIntField(validUntil, 'validUntil', MAX_U48);
  if (vu !== 0n && vu <= va) throw new Error('validUntil must be greater than validAfter.');
  const raw = '0x' + ENABLE_SESSION_SEL + addrWord(sk) + strip(root) + u256(va) + u256(vu);
  if (wrapExecute) {
    return encodeExecute(needNonZeroAddress(validator, 'validator'), 0n, raw);
  }
  return raw;
}

/** Direct call to BlacksmithSessionValidator.disableSession (revokes one key without uninstalling). */
export function encodeDisableSession({ sessionKey, validator, wrapExecute = false }) {
  const raw = '0x' + DISABLE_SESSION_SEL + addrWord(needNonZeroAddress(sessionKey, 'sessionKey'));
  if (wrapExecute) {
    return encodeExecute(needNonZeroAddress(validator, 'validator'), 0n, raw);
  }
  return raw;
}

/** O(1) bulk revocation call to BlacksmithSessionValidator.bumpEpoch(). */
export function encodeBumpEpoch({ validator, wrapExecute = true } = {}) {
  const raw = '0x' + BUMP_EPOCH_SEL;
  if (wrapExecute) {
    return encodeExecute(needNonZeroAddress(validator, 'validator'), 0n, raw);
  }
  return raw;
}

export function encodeAccountEpoch({ account }) {
  return '0x' + ACCOUNT_EPOCH_SEL + addrWord(needNonZeroAddress(account, 'account'));
}

export function encodeIsSessionActive({ account, sessionKey }) {
  return (
    '0x' +
    IS_SESSION_ACTIVE_SEL +
    addrWord(needNonZeroAddress(account, 'account')) +
    addrWord(needNonZeroAddress(sessionKey, 'sessionKey'))
  );
}

/**
 * Encode `userOp.signature` for `BlacksmithSessionValidator.validateUserOp`:
 *   sessionKey (20 bytes) || ecdsaSig (65 bytes) || optional Merkle proof tail.
 */
export function encodeSessionSignature({ sessionKey, ecdsaSig, permission, proof, permissions, proofs }) {
  const sk = strip(needNonZeroAddress(sessionKey, 'sessionKey'));
  const sig = strip(needHex(ecdsaSig, 'ecdsaSig'));
  if (sig.length !== 130) {
    throw new Error('ecdsaSig must be 65 bytes (0x + 130 hex).');
  }
  if (permissions !== undefined) {
    if (!Array.isArray(permissions) || !permissions.length) {
      throw new Error('permissions must be a non-empty array for batch proof.');
    }
    const tail = strip(encodeBatchProof(permissions, proofs || permissions.map(() => [])));
    return '0x' + sk + sig + tail;
  }
  if (permission !== undefined) {
    const tail = strip(encodePermissionProof(permission, proof || []));
    return '0x' + sk + sig + tail;
  }
  return '0x' + sk + sig;
}

function parseWindowSeconds(label) {
  const s = String(label || '').trim().toLowerCase();
  const m = s.match(/^(\d+)\s*([smhd])$/);
  if (!m) return null;
  const n = BigInt(m[1]);
  const mult = m[2] === 's' ? 1n : m[2] === 'm' ? 60n : m[2] === 'h' ? 3600n : 86400n;
  return n * mult;
}

/**
 * Compile Policy Engine v2 rules into on-chain ERC-7579 `BlacksmithSpendHook` and
 * `BlacksmithSessionValidator` installation/config calldata, reporting dual-enforcement coverage.
 */
export function compilePolicyToErc7579Config(
  policy,
  { hook, validator, sessionKey, validAfter = 0, validUntil = 0xfffffffffffe, defaultWindowSeconds = 86400 } = {},
) {
  const onchainEnforced = [];
  const localOnly = [];
  const limits = [];

  // 1. Derive rolling-window limits from policy.windows (smallest window per asset) or per-op caps.
  const windows = (policy && policy.windows) || {};
  let nativeLimit = null;
  let nativeWinSec = BigInt(defaultWindowSeconds);
  const erc20Limits = new Map();

  for (const [winKey, winSpec] of Object.entries(windows)) {
    const sec = parseWindowSeconds(winKey);
    if (!sec || !winSpec || typeof winSpec !== 'object') continue;
    if (winSpec.max_native_wei != null) {
      const cap = BigInt(winSpec.max_native_wei);
      if (cap > 0n && (nativeLimit === null || cap < nativeLimit)) {
        nativeLimit = cap;
        nativeWinSec = sec;
      }
    }
    const erc = winSpec.max_erc20 || {};
    for (const [tok, val] of Object.entries(erc)) {
      const tLow = tok.toLowerCase();
      const cap = BigInt(val);
      if (cap <= 0n) continue;
      const prev = erc20Limits.get(tLow);
      if (!prev || cap < prev.limitWei) {
        erc20Limits.set(tLow, { token: tLow, limitWei: cap, windowSeconds: sec });
      }
    }
  }

  if (nativeLimit === null && policy && policy.max_native_wei != null && BigInt(policy.max_native_wei) > 0n) {
    nativeLimit = BigInt(policy.max_native_wei);
  }
  if (nativeLimit !== null) {
    limits.push({ token: ZERO_ADDR, limitWei: nativeLimit, windowSeconds: nativeWinSec });
    onchainEnforced.push(`native rolling spend limit (${nativeLimit} wei / ${nativeWinSec}s)`);
  }

  const maxErc = (policy && policy.max_erc20) || {};
  for (const [tok, val] of Object.entries(maxErc)) {
    const tLow = tok.toLowerCase();
    if (!erc20Limits.has(tLow) && BigInt(val) > 0n) {
      erc20Limits.set(tLow, { token: tLow, limitWei: BigInt(val), windowSeconds: BigInt(defaultWindowSeconds) });
    }
  }
  for (const entry of erc20Limits.values()) {
    limits.push(entry);
    onchainEnforced.push(`ERC-20 ${entry.token} rolling spend limit (${entry.limitWei} / ${entry.windowSeconds}s)`);
  }

  const allowedRecipients = Array.isArray(policy && policy.allow_recipients)
    ? [...new Set(policy.allow_recipients.map((a) => needNonZeroAddress(a, 'allow_recipients').toLowerCase()))]
    : [];
  if (allowedRecipients.length > 0) {
    onchainEnforced.push(`recipient allowlist (${allowedRecipients.length} addresses)`);
  }

  // 2. Compile target+selector bounds and Merkle Permission tree.
  const compiled = compilePolicyToSessionPerms(policy || {}, { validAfter });
  const targetSelectors = [];
  const seenTS = new Set();
  for (const p of compiled.permissions) {
    const k = `${p.target}:${p.sig}`;
    if (!seenTS.has(k)) {
      seenTS.add(k);
      targetSelectors.push({ target: p.target, selector: p.sig, allowed: true });
    }
  }
  if (targetSelectors.length > 0) {
    onchainEnforced.push(`(target, selector) bounds (${targetSelectors.length} pairs)`);
  }

  if (!hook || !limits.length) {
    const reason = !hook ? 'no hook address' : 'hook requires a positive spend limit';
    for (const rule of onchainEnforced.splice(0)) localOnly.push(`${rule} (${reason})`);
  }
  let merkleRoot = '0x' + '00'.repeat(32);
  let proofs = [];
  if (compiled.permissions.length > 0) {
    const tree = sessionMerkle({ permissions: compiled.permissions });
    merkleRoot = tree.root;
    proofs = tree.proofs;
    const rule = `Merkle Permission tree (${compiled.permissions.length} leaves)`;
    if (validator && sessionKey) onchainEnforced.push(rule);
    else localOnly.push(`${rule} (requires validator and session key)`);
  }

  if (policy && policy.portfolio_caps) {
    localOnly.push('portfolio_caps (enforced locally by signerd/policy.mjs)');
  }
  if (policy && policy.gas_limits) {
    localOnly.push('gas_limits (enforced locally by signerd/policy.mjs)');
  }

  let hookInstallCallData = null;
  let hookConfigCallData = null;
  if (hook && limits.length > 0) {
    const primary = limits[0];
    hookInstallCallData = encodeInstallSpendLimitHook({
      hook,
      token: primary.token,
      limitWei: primary.limitWei,
      windowSeconds: primary.windowSeconds,
      allowedRecipients,
    });
    const extraLimits = limits.slice(1);
    if (extraLimits.length > 0 || targetSelectors.length > 0) {
      hookConfigCallData = encodeHookConfigBatch({
        hook,
        limits: extraLimits,
        targetSelectors,
        targetSelectorAllowlistEnabled: targetSelectors.length > 0 ? true : undefined,
      });
    }
  }

  let validatorInstallCallData = null;
  if (validator && sessionKey) {
    validatorInstallCallData = encodeSessionEnable({
      validator,
      sessionKey,
      merkleRoot,
      validAfter,
      validUntil,
    });
  }

  return {
    hookInstallCallData,
    hookConfigCallData,
    validatorInstallCallData,
    merkleRoot,
    permissions: compiled.permissions,
    proofs,
    limits,
    allowedRecipients,
    targetSelectors,
    onchainEnforced,
    localOnly,
  };
}

export async function resolveAccount(accountOrOwner, opts = {}) {
  const url = opts.rpcUrl || getRpcUrl();
  if (!url) throw new Error('No RPC URL.');
  const addr = needAddress(opts.account || accountOrOwner, 'account');
  const [codeHex, ethHex, depHex, nonceHex] = await Promise.all([
    jrpc(url, 'eth_getCode', [addr, 'latest']),
    jrpc(url, 'eth_getBalance', [addr, 'latest']),
    jrpc(url, 'eth_call', [{ to: ENTRY_POINT_V07, data: encodeBalanceOf(addr) }, 'latest']),
    jrpc(url, 'eth_call', [{ to: ENTRY_POINT_V07, data: encodeGetNonce(addr, opts.nonceKey ?? 0n) }, 'latest']),
  ]);
  const deployed = hasCode(codeHex);
  return {
    version: 'erc7579-v07',
    entryPoint: ENTRY_POINT_V07,
    entryPointVersion: '0.7',
    account: addr,
    deployed,
    batch: true,
    execOk: deployed,
    eth: word(ethHex),
    deposit: word(depHex),
    nonce: word(nonceHex),
    picked: {
      aa: addr,
      source: 'erc7579',
      deployed,
      rescue: false,
      factoryMissing: false,
      legacyStranded: false,
      altAa: '',
      altSource: '',
    },
  };
}

export const erc7579V07Adapter = Object.freeze({
  id: 'erc7579-v07',
  name: 'ERC-7579 / Kernel v3 (EntryPoint v0.7)',
  entryPoint: ENTRY_POINT_V07,
  entryPointVersion: '0.7',
  accountFactory: KERNEL_V3_FACTORY,
  moduleTypes: ERC7579_MODULE_TYPE,
  resolveAccount,
  encodeExecute,
  encodeExecuteBatch,
  packUserOp,
  unpackUserOp,
  hashUserOp,
  decodeCallData,
  encodeSessionEnable,
  encodeSessionDisable,
  encodeHandleOps,
  encodeGetUserOpHash,
  encodeGetNonce,
  encodeBalanceOf,
  encodeMode,
  encodeInstallModule,
  encodeUninstallModule,
  encodeIsModuleInstalled,
  encodeInstallSpendLimitHook,
  encodeUninstallSpendLimitHook,
  encodeSetSpendLimit,
  encodeRemoveSpendLimit,
  encodeSetRecipientAllowed,
  encodeSetRecipientAllowlistEnabled,
  encodeSetTargetSelectorAllowed,
  encodeSetTargetSelectorAllowlistEnabled,
  encodeSetHookPaused,
  encodeRemainingBudget,
  encodeHookConfigBatch,
  encodeEnableSession,
  encodeDisableSession,
  encodeBumpEpoch,
  encodeAccountEpoch,
  encodeIsSessionActive,
  encodeSessionSignature,
  compilePolicyToErc7579Config,
  encodeInstallGuardianRecovery,
  encodeUninstallGuardianRecovery,
  encodeInitiateRecovery,
  encodeApproveRecovery,
  encodeExecuteRecovery,
  encodeCancelRecovery,
  packAccountGasLimits,
  unpackAccountGasLimits,
  packGasFees,
  unpackGasFees,
  packInitCode,
  packPaymasterAndData,
  requiredPrefund,
});

export default erc7579V07Adapter;
