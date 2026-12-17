/**
 * Cross-component End-to-End Verification:
 *   Rust `blacksmith-signer` (signer/)
 *     -> `mcp/pq-tools.mjs` (`pq_draft_intent` + `pq_explain_envelope`)
 *     -> `pq-protocol/` (`validateSignedEnvelope`, `decodeOperation`, `encodeEnvelopeCall`)
 *     -> `contracts-pq/` (`SLHDSASHA2128sOpt`, `PQVaultFactory`, `PQVault`) executed on real Anvil EVM.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { encodeEnvelopeCall } from '../../pq-protocol/abi.mjs';
import { decodeOperation } from '../../pq-protocol/codec.mjs';
import { OP_KIND } from '../../pq-protocol/constants.mjs';
import { validateSignedEnvelope } from '../../pq-protocol/journal.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../../pq-protocol/manifest.mjs';
import { createPqHandlers } from '../../mcp/pq-tools.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../..');

function resolveTool(name, fallbackDir) {
  const candidate = join(fallbackDir, name);
  if (existsSync(candidate)) return candidate;
  return name;
}

const ANVIL = resolveTool('anvil', join(process.env.HOME || '', '.foundry/bin'));
const FORGE = resolveTool('forge', join(process.env.HOME || '', '.foundry/bin'));
const CAST = resolveTool('cast', join(process.env.HOME || '', '.foundry/bin'));

function findFreePort() {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolvePort(addr.port));
    });
    srv.on('error', reject);
  });
}

async function rpc(url, method, params = []) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const json = await res.json();
  if (json.error) {
    throw new Error(`RPC ${method} failed: ${JSON.stringify(json.error)}`);
  }
  return json.result;
}

async function waitReceipt(url, txHash) {
  for (let i = 0; i < 40; i++) {
    const rec = await rpc(url, 'eth_getTransactionReceipt', [txHash]);
    if (rec) return rec;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`receipt timeout for ${txHash}`);
}

async function waitForAnvil(url) {
  for (let i = 0; i < 40; i++) {
    try {
      const cid = await rpc(url, 'eth_chainId');
      if (cid === '0x1') return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('anvil did not start in time');
}

function ensureSignerBinary() {
  const debugBin = join(repoRoot, 'signer/target/debug/blacksmith-signer');
  if (existsSync(debugBin)) return debugBin;
  execFileSync('cargo', ['build', '--locked', '-p', 'pq-cli'], {
    cwd: join(repoRoot, 'signer'),
    stdio: 'pipe',
  });
  assert.ok(existsSync(debugBin), 'blacksmith-signer binary not built');
  return debugBin;
}

function ensureContractsBuilt() {
  const verifierArtifact = join(
    repoRoot,
    'contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json'
  );
  if (!existsSync(verifierArtifact)) {
    execFileSync(FORGE, ['build'], {
      cwd: join(repoRoot, 'contracts-pq'),
      stdio: 'pipe',
    });
  }
  assert.ok(existsSync(verifierArtifact), 'contracts-pq artifacts missing');
}

function readArtifactBytecode(relPath) {
  const parsed = JSON.parse(readFileSync(join(repoRoot, relPath), 'utf8'));
  return parsed.bytecode.object;
}

test('Cross-component E2E: Rust blacksmith-signer -> pq-protocol + MCP pq-tools -> onchain contracts-pq PQVault', async () => {
  const signerBin = ensureSignerBinary();
  ensureContractsBuilt();

  const tmp = mkdtempSync(join(tmpdir(), 'blacksmith-e2e-'));
  let anvilProc = null;

  try {
    // 1. Keygen in Rust blacksmith-signer (real FIPS 205 SLH-DSA-SHA2-128s keys)
    const passFile = join(tmp, 'pass.txt');
    writeFileSync(passFile, 'e2e-cross-component-passphrase\n', { mode: 0o600 });
    chmodSync(passFile, 0o600);

    const dailyKs = join(tmp, 'daily.keystore.json');
    const recoveryKs = join(tmp, 'recovery.keystore.json');
    const keygenRaw = execFileSync(
      signerBin,
      [
        'keygen',
        '--daily-out',
        dailyKs,
        '--recovery-out',
        recoveryKs,
        '--pass-file',
        passFile,
        '--fast-kdf',
      ],
      { encoding: 'utf8' }
    );
    const keygen = JSON.parse(keygenRaw);
    const dailyPk = keygen.daily.publicKey;
    const recoveryPk = keygen.recovery.publicKey;
    assert.match(dailyPk, /^0x[0-9a-f]{64}$/);
    assert.match(recoveryPk, /^0x[0-9a-f]{64}$/);

    // 2. Start local Anvil (chainId 1) and deploy SLHDSASHA2128sOpt + PQVaultFactory + PQVault
    const port = await findFreePort();
    const rpcUrl = `http://127.0.0.1:${port}`;
    anvilProc = spawn(ANVIL, ['--chain-id', '1', '--port', String(port), '--silent'], {
      stdio: 'ignore',
    });
    await waitForAnvil(rpcUrl);

    const accounts = await rpc(rpcUrl, 'eth_accounts');
    const deployer = accounts[0];

    // Deploy SLHDSASHA2128sOpt
    const verifierBytecode = readArtifactBytecode(
      'contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json'
    );
    const verifierTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      { from: deployer, data: verifierBytecode, gas: '0x500000' },
    ]);
    const verifierReceipt = await waitReceipt(rpcUrl, verifierTx);
    assert.equal(verifierReceipt.status, '0x1', 'verifier deploy failed');
    const verifierAddr = verifierReceipt.contractAddress;

    // Deploy PQVaultFactory(verifierAddr, FIRST_RELEASE_PROFILE_ID)
    const factoryBytecode = readArtifactBytecode(
      'contracts-pq/out/PQVaultFactory.sol/PQVaultFactory.json'
    );
    const factoryArgs = execFileSync(
      CAST,
      ['abi-encode', 'constructor(address,bytes32)', verifierAddr, FIRST_RELEASE_PROFILE_ID],
      { encoding: 'utf8' }
    )
      .trim()
      .replace(/^0x/, '');
    const factoryTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      { from: deployer, data: factoryBytecode + factoryArgs, gas: '0x500000' },
    ]);
    const factoryReceipt = await waitReceipt(rpcUrl, factoryTx);
    assert.equal(factoryReceipt.status, '0x1', 'factory deploy failed');
    const factoryAddr = factoryReceipt.contractAddress;

    // Create PQVault via PQVaultFactory.createVault(dailyPk, recoveryPk, salt)
    const salt = '0x' + '42'.repeat(32);
    const predictedVault = execFileSync(
      CAST,
      [
        'call',
        '--rpc-url',
        rpcUrl,
        factoryAddr,
        'predictVault(bytes32,bytes32,bytes32)(address)',
        dailyPk,
        recoveryPk,
        salt,
      ],
      { encoding: 'utf8' }
    ).trim();

    const createData = execFileSync(
      CAST,
      [
        'calldata',
        'createVault(bytes32,bytes32,bytes32)',
        dailyPk,
        recoveryPk,
        salt,
      ],
      { encoding: 'utf8' }
    ).trim();
    const createTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      { from: deployer, to: factoryAddr, data: createData, gas: '0x500000' },
    ]);
    const createReceipt = await waitReceipt(rpcUrl, createTx);
    assert.equal(createReceipt.status, '0x1', 'createVault failed');

    // Fund the deployed PQVault with 2 ETH
    const fundTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      {
        from: deployer,
        to: predictedVault,
        value: '0x' + (2n * 10n ** 18n).toString(16),
        gas: '0x10000',
      },
    ]);
    const fundReceipt = await waitReceipt(rpcUrl, fundTx);
    assert.equal(fundReceipt.status, '0x1', 'vault funding failed');

    // 3. Draft PAY UnsignedIntent via MCP `pq_draft_intent`
    const latestBlock = await rpc(rpcUrl, 'eth_getBlockByNumber', ['latest', false]);
    const blockTs = Number.parseInt(latestBlock.timestamp, 16);
    const recipient = '0x000000000000000000000000000000000000b001';

    const pqHandlers = createPqHandlers(async () => {
      throw new Error('offline draft/explain must not touch RPC');
    });

    const draftJson = JSON.parse(
      await pqHandlers.pq_draft_intent({
        op_kind: 'PAY',
        vault: predictedVault,
        key_epoch: 0,
        sequence: 0,
        valid_from: blockTs - 10,
        valid_until: blockTs + 1800,
        legs: [{ recipient, amount_eth: '0.5' }],
      })
    );
    assert.equal(draftJson.requiredSignatures, 1);

    const intentPath = join(tmp, 'intent.json');
    const signedPath = join(tmp, 'signed.json');
    writeFileSync(intentPath, JSON.stringify(draftJson.intent, null, 2));

    // 4. Sign the MCP-drafted UnsignedIntent using Rust `blacksmith-signer sign`
    const signOut = JSON.parse(
      execFileSync(
        signerBin,
        [
          'sign',
          '--intent-file',
          intentPath,
          '--out-file',
          signedPath,
          '--daily-keystore',
          dailyKs,
          '--pass-file',
          passFile,
          '--yes',
        ],
        { encoding: 'utf8' }
      )
    );
    assert.equal(signOut.status, 'signed');
    assert.equal(signOut.signatureCount, 1);
    assert.equal(signOut.operationId, draftJson.intent.operationId);

    // 5. Verify with Rust `blacksmith-signer verify`
    const verifyOut = JSON.parse(
      execFileSync(
        signerBin,
        ['verify', '--envelope-file', signedPath, '--daily-pk', dailyPk],
        { encoding: 'utf8' }
      )
    );
    assert.equal(verifyOut.valid, true);

    // 6. Decode and validate with `pq-protocol/` and explain with `mcp/pq-tools.mjs`
    const envelopeObj = JSON.parse(readFileSync(signedPath, 'utf8'));
    const validated = validateSignedEnvelope(envelopeObj);
    const decoded = decodeOperation(validated.opHex);
    assert.equal(decoded.opKind, OP_KIND.PAY);
    assert.equal(decoded.vault.toLowerCase(), predictedVault.toLowerCase());
    assert.equal(decoded.legs.length, 1);
    assert.equal(decoded.legs[0].recipient.toLowerCase(), recipient);
    assert.equal(decoded.legs[0].amount, 5n * 10n ** 17n);

    const explainedText = await pqHandlers.pq_explain_envelope({ envelope: envelopeObj });
    assert.match(explainedText, /SignedEnvelope/i);
    assert.match(explainedText, /PAY/);
    assert.match(explainedText, /0\.5 ETH/);
    assert.match(explainedText, new RegExp(recipient, 'i'));
    assert.match(explainedText, new RegExp(predictedVault, 'i'));

    // 7. Verify directly onchain against `contracts-pq/` SLHDSASHA2128sOpt & PQVault!
    const directVerify = execFileSync(
      CAST,
      [
        'call',
        '--rpc-url',
        rpcUrl,
        verifierAddr,
        'verify(bytes32,bytes,bytes)(bool)',
        dailyPk,
        validated.opHex,
        validated.signatures[0],
      ],
      { encoding: 'utf8' }
    ).trim();
    assert.equal(directVerify, 'true', 'onchain SLHDSASHA2128sOpt.verify must return true');

    const { method, calldata } = encodeEnvelopeCall(validated);
    assert.equal(method, 'pay');

    const payTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      { from: deployer, to: predictedVault, data: calldata, gas: '0x4c4b40' }, // 5,000,000 gas ceiling
    ]);
    const payReceipt = await waitReceipt(rpcUrl, payTx);
    assert.equal(payReceipt.status, '0x1', 'onchain PQVault.pay must succeed');

    const gasUsed = Number.parseInt(payReceipt.gasUsed, 16);
    assert.ok(gasUsed < 5_000_000, `onchain pay gas ${gasUsed} must stay under 5M ceiling`);

    const recipientBalHex = await rpc(rpcUrl, 'eth_getBalance', [recipient, 'latest']);
    assert.equal(BigInt(recipientBalHex), 5n * 10n ** 17n, 'recipient must receive exact 0.5 ETH');

    const seqAfter = execFileSync(
      CAST,
      ['call', '--rpc-url', rpcUrl, predictedVault, 'ordinarySeq()(uint64)'],
      { encoding: 'utf8' }
    ).trim();
    assert.equal(seqAfter, '1', 'ordinarySeq must advance to 1');

    // Replay of the exact same signed envelope must revert onchain
    await assert.rejects(
      () => rpc(rpcUrl, 'eth_call', [{ from: deployer, to: predictedVault, data: calldata }, 'latest']),
      /revert/i,
      'replaying consumed envelope must revert onchain'
    );
  } finally {
    if (anvilProc) {
      anvilProc.kill('SIGTERM');
    }
    rmSync(tmp, { recursive: true, force: true });
  }
});
