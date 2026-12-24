import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const WORKER_PATH = join(dirname(fileURLToPath(import.meta.url)), 'signer-worker.mjs');

function assertStrongKeystore(keystorePath) {
  let j;
  try {
    j = JSON.parse(readFileSync(keystorePath, 'utf8'));
  } catch {
    throw new Error('keystore is not valid JSON.');
  }
  const crypto = j.crypto || {};
  const p = crypto.kdfparams || {};
  if (crypto.kdf !== 'scrypt' || crypto.cipher !== 'aes-128-ctr') {
    throw new Error('keystore must be scrypt + aes-128-ctr');
  }
  if (Number(p.n) !== 262144 || Number(p.r) !== 8 || Number(p.p) !== 1 || Number(p.dklen) !== 32) {
    throw new Error('keystore scrypt must be N=262144, r=8, p=1. Re-import the key. Foundry cast wallet new uses N=8192, which this wallet refuses.');
  }
  return j;
}

// Not configuration. These are stripped so a shell or Foundry leftover cannot reach cast or the signer worker.
const dropFromCast = [
  'BLACKSMITH_KEYSTORE_PASS',
  'BLACKSMITH_IMPORT_KEY',
  'CAST_PASSWORD',
  'CAST_UNSAFE_PASSWORD',
  'ETH_PASSWORD',
  'ETH_PRIVATE_KEY',
  'FOUNDRY_ETH_PRIVATE_KEY',
  'PRIVATE_KEY',
  'MNEMONIC',
];

function castEnv() {
  const env = { ...process.env };
  for (const k of dropFromCast) delete env[k];
  return env;
}

let cachedCastCheck = null;

export function isCastAvailable({ fresh = false } = {}) {
  if (!fresh && cachedCastCheck !== null) return cachedCastCheck;
  const r = spawnSync('cast', ['--version'], { encoding: 'utf8', env: castEnv() });
  const ok = !r.error && r.status === 0;
  cachedCastCheck = ok;
  return ok;
}

export function resolveSignerBackend(override) {
  const raw = String(override || process.env.BLACKSMITH_SIGNER_BACKEND || 'auto').trim().toLowerCase();
  if (raw === 'cast') return 'cast';
  if (raw === 'worker' || raw === 'node') return 'worker';
  if (raw !== '' && raw !== 'auto') {
    throw new Error(`Invalid BLACKSMITH_SIGNER_BACKEND "${raw}". Use "auto", "cast", or "worker".`);
  }
  return isCastAvailable() ? 'cast' : 'worker';
}

export function signerBackendInfo({ fresh = false } = {}) {
  const castAvailable = isCastAvailable({ fresh });
  const configured = String(process.env.BLACKSMITH_SIGNER_BACKEND || 'auto').trim().toLowerCase() || 'auto';
  const active = resolveSignerBackend();
  return {
    configured,
    active,
    castAvailable,
    workerPath: WORKER_PATH,
  };
}

function runWorker(args) {
  const r = spawnSync(process.execPath, [WORKER_PATH, ...args], { encoding: 'utf8', env: castEnv() });
  if (r.error) throw r.error;
  if (r.status !== 0) {
    const msg = String(r.stderr || r.stdout || 'signer-worker failed').trim();
    throw new Error(msg);
  }
  return String(r.stdout || '').trim();
}

function runCast(args) {
  const r = spawnSync('cast', args, { encoding: 'utf8', env: castEnv() });
  if (r.error) {
    if (r.error.code === 'ENOENT') {
      throw new Error('Signing needs Foundry cast on PATH (or set BLACKSMITH_SIGNER_BACKEND=worker). cast decrypts the keystore. This process does not.');
    }
    throw r.error;
  }
  if (r.status !== 0) {
    const msg = String(r.stderr || r.stdout || 'cast failed').trim();
    throw new Error(msg);
  }
  return String(r.stdout || '').trim();
}

export function castKeyAddress(keystorePath, passwordFile) {
  const j = assertStrongKeystore(keystorePath);
  const backend = resolveSignerBackend();
  const out =
    backend === 'worker'
      ? runWorker(['address', '--keystore', keystorePath, '--password-file', passwordFile])
      : runCast(['wallet', 'address', '--keystore', keystorePath, '--password-file', passwordFile]);
  const m = out.match(/0x[0-9a-fA-F]{40}/);
  if (!m) throw new Error(`${backend} address returned no address`);
  const fileAddr = String(j.address || '').replace(/^0x/i, '').toLowerCase();
  if (fileAddr !== m[0].slice(2).toLowerCase()) throw new Error('keystore address does not match the key');
  return m[0];
}

export function castSign(keystorePath, passwordFile, hash32, { personal }) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(hash32 || ''))) throw new Error('cast signs a 32-byte hash.');
  assertStrongKeystore(keystorePath);
  const backend = resolveSignerBackend();
  const args =
    backend === 'worker'
      ? ['sign', '--keystore', keystorePath, '--password-file', passwordFile]
      : ['wallet', 'sign', '--keystore', keystorePath, '--password-file', passwordFile];
  if (!personal) args.push('--no-hash');
  args.push(hash32);
  const out = backend === 'worker' ? runWorker(args) : runCast(args);
  const m = out.match(/0x[0-9a-fA-F]{130}/);
  if (!m) throw new Error(`${backend} sign returned no signature`);
  return m[0];
}

export function castVerify(address, hash32, signature, { personal = true } = {}) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(address || ''))) return false;
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(hash32 || ''))) return false;
  if (!/^0x[0-9a-fA-F]{130}$/.test(String(signature || ''))) return false;
  const backend = resolveSignerBackend();
  if (backend === 'worker') {
    const args = ['verify', '--address', address];
    if (!personal) args.push('--no-hash');
    args.push(hash32, signature);
    const r = spawnSync(process.execPath, [WORKER_PATH, ...args], { encoding: 'utf8', env: castEnv() });
    if (r.error) throw r.error;
    return r.status === 0;
  }
  const args = ['wallet', 'verify', '--address', address];
  if (!personal) args.push('--no-hash');
  args.push(hash32, signature);
  const r = spawnSync('cast', args, { encoding: 'utf8', env: castEnv() });
  if (r.error) {
    if (r.error.code === 'ENOENT') {
      throw new Error('Signature verification needs Foundry cast on PATH (or BLACKSMITH_SIGNER_BACKEND=worker).');
    }
    throw r.error;
  }
  return r.status === 0;
}

export function castMktx(keystorePath, passwordFile, tx) {
  assertStrongKeystore(keystorePath);
  const backend = resolveSignerBackend();
  const args = [
    'mktx',
    '--keystore',
    keystorePath,
    '--password-file',
    passwordFile,
    '--chain',
    String(tx.chainId),
    '--nonce',
    String(tx.nonce),
    '--gas-limit',
    String(tx.gas),
    '--priority-gas-price',
    String(tx.maxPriorityFeePerGas),
    '--gas-price',
    String(tx.maxFeePerGas),
    '--value',
    String(tx.value || 0n),
    tx.to,
  ];
  const data = String(tx.data || '0x');
  if (data !== '0x') args.push(data);
  let out;
  try {
    out = backend === 'worker' ? runWorker(args) : runCast([...args, '--rpc-url', 'http://127.0.0.1:0']);
  } catch {
    throw new Error('Could not sign the outer handleOps transaction locally.');
  }
  const m = out.match(/0x[0-9a-fA-F]+/);
  if (!m || m[0].length < 10) throw new Error(`${backend} mktx returned no raw transaction`);
  return m[0];
}
