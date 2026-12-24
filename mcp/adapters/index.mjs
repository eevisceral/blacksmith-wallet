import { kernelV2Adapter } from './kernel-v2.mjs';
import {
  ERC7579_EXECUTE_SEL,
  INSTALL_MODULE_SEL,
  UNINSTALL_MODULE_SEL,
  erc7579V07Adapter,
} from './erc7579-v07.mjs';

export const DEFAULT_ACCOUNT_VERSION = 'kernel-v2';
export const ACCOUNT_VERSIONS = Object.freeze(['kernel-v2', 'erc7579-v07']);

const ALIASES = Object.freeze({
  '': 'kernel-v2',
  'kernel-v2': 'kernel-v2',
  'kernel-0.2': 'kernel-v2',
  v1: 'kernel-v2',
  '0.6': 'kernel-v2',
  ep06: 'kernel-v2',
  'erc7579-v07': 'erc7579-v07',
  erc7579: 'erc7579-v07',
  'kernel-v3': 'erc7579-v07',
  v2: 'erc7579-v07',
  v3: 'erc7579-v07',
  '0.7': 'erc7579-v07',
  ep07: 'erc7579-v07',
});

const REGISTRY = Object.freeze({
  'kernel-v2': kernelV2Adapter,
  'erc7579-v07': erc7579V07Adapter,
});

export function normalizeAccountVersion(version) {
  if (version == null || String(version).trim() === '') return DEFAULT_ACCOUNT_VERSION;
  const key = String(version).trim().toLowerCase();
  const resolved = Object.hasOwn(ALIASES, key) ? ALIASES[key] : undefined;
  if (!resolved) {
    throw new Error(`Unsupported account_version "${version}". Supported: ${ACCOUNT_VERSIONS.join(', ')}.`);
  }
  return resolved;
}

export function getAdapter(version = DEFAULT_ACCOUNT_VERSION) {
  return REGISTRY[normalizeAccountVersion(version)];
}

export function detectAdapterFromCallData(callData) {
  const s = String(callData || '')
    .replace(/^0x/i, '')
    .toLowerCase();
  const sel = s.slice(0, 8);
  if (sel === ERC7579_EXECUTE_SEL || sel === INSTALL_MODULE_SEL || sel === UNINSTALL_MODULE_SEL) {
    return erc7579V07Adapter;
  }
  return kernelV2Adapter;
}

export function detectAdapterFromUserOp(op) {
  if (op && typeof op === 'object') {
    if (op.accountGasLimits !== undefined || op.gasFees !== undefined) {
      return erc7579V07Adapter;
    }
    if (op.callData) {
      return detectAdapterFromCallData(op.callData);
    }
  }
  return kernelV2Adapter;
}

export function listAdapters() {
  return ACCOUNT_VERSIONS.map((id) => {
    const a = REGISTRY[id];
    return {
      id: a.id,
      name: a.name,
      entryPoint: a.entryPoint,
      entryPointVersion: a.entryPointVersion,
    };
  });
}

export { kernelV2Adapter, erc7579V07Adapter };
