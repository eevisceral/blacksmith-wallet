#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import {
  readPassphrase,
  readRelayerPassphrase,
  writeKeystore,
  writeRelayerKeystore,
  keystorePath,
  relayerKeystorePath,
  withPasswordFile,
} from './keystore.mjs';
import { randomPrivateKeyBytes } from './eth-crypto.mjs';
import { signPolicyFile } from './policy.mjs';

const cmd = process.argv[2] || '';
if (cmd === 'path') {
  writeFileSync(1, keystorePath() + '\n');
  process.exit(0);
}
if (cmd === 'relayer-path') {
  writeFileSync(1, relayerKeystorePath() + '\n');
  process.exit(0);
}
const isRelayer = cmd.startsWith('relayer-');
const pass = isRelayer ? readRelayerPassphrase({ interactive: true }) : readPassphrase({ interactive: true });
if (!pass) {
  console.error(isRelayer ? 'Set BLACKSMITH_RELAYER_PASS_FILE or BLACKSMITH_KEYSTORE_PASS_FILE (mode 0600).' : 'Set BLACKSMITH_KEYSTORE_PASS_FILE (mode 0600).');
  process.exit(1);
}
if (cmd === 'generate' || cmd === 'relayer-generate') {
  const raw = randomPrivateKeyBytes();
  let r;
  try {
    r = isRelayer ? writeRelayerKeystore(raw, pass) : writeKeystore(raw, pass);
  } finally {
    raw.fill(0);
  }
  console.log('wrote', r.path);
  console.log('address', r.address);
  process.exit(0);
}
if (cmd === 'import' || cmd === 'relayer-import') {
  const file = process.env.BLACKSMITH_IMPORT_KEY_FILE;
  const key = String(file ? readFileSync(file, 'utf8') : process.env.BLACKSMITH_IMPORT_KEY || '').trim();
  if (!file && process.env.BLACKSMITH_IMPORT_KEY) {
    console.error('BLACKSMITH_IMPORT_KEY stays in the parent environment. Prefer BLACKSMITH_IMPORT_KEY_FILE mode 0600, then delete that file.');
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) {
    console.error('Set BLACKSMITH_IMPORT_KEY_FILE to a mode-0600 file containing a 32-byte hex private key.');
    process.exit(1);
  }
  const raw = Buffer.from(key.slice(2), 'hex');
  let r;
  try {
    r = isRelayer ? writeRelayerKeystore(raw, pass) : writeKeystore(raw, pass);
  } finally {
    raw.fill(0);
  }
  console.log('wrote', r.path);
  console.log('address', r.address);
  process.exit(0);
}
if (cmd === 'sign-policy' || cmd === 'sign-policy-v2') {
  const v2 = cmd === 'sign-policy-v2' || process.argv.includes('--v2') || process.argv.includes('--pin-integrity');
  const r = withPasswordFile(
    (pwFile) => signPolicyFile({ keystoreFile: keystorePath(), passwordFile: pwFile, version: v2 ? 2 : 1, pinIntegrity: v2 }),
    pass,
  );
  console.log('wrote', r.sigPath);
  console.log('version', r.version);
  console.log('signer', r.signer);
  console.log('hash', r.hash);
  if (r.manifestHash) {
    console.log('manifestHash', r.manifestHash);
    console.log('pinnedFiles', r.fileCount);
  }
  process.exit(0);
}
console.error('Usage: generate | import | path | relayer-generate | relayer-import | relayer-path | sign-policy [--v2]');
process.exit(1);
