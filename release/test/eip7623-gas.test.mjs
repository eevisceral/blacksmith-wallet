/**
 * EIP-7623 ~8 KB SLH-DSA Calldata Gas & Bound Verification (Anvil Prague).
 *
 * Verifies real ~7,856-byte SLH-DSA-SHA2-128s calldata across all four PQVault
 * signed entrypoints (`pay`, `rotate`, `startRecovery`, `cancelRecovery`) against:
 * 1. Exact EIP-7623 calldata floor math (`21000 + 10 * tokens`, where
 *    `tokens = zeroBytes + 4 * nonZeroBytes`, i.e. `21000 + 10*zero + 40*nonZero`),
 * 2. JS/MCP `checkGasBounds` ceilings (`BUDGET_ORDINARY_GAS`, `BUDGET_HEAVY_GAS`,
 *    `EIP7825_70PCT_CEILING`),
 * 3. Actual Anvil Prague (`--hardfork prague`) `eth_estimateGas` and executed `gasUsed`,
 *    confirming `gasBounds` always covers both the EIP-7623 floor and real Prague
 *    execution gas without exceeding the block gas limit.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  VAULT_SELECTORS,
  computeEip7623Floor,
  decodePendingRecovery,
  encodeEnvelopeCall,
} from '../../pq-protocol/abi.mjs';
import { hexToBytes } from '../../pq-protocol/codec.mjs';
import { CHANGE_MASK, GAS_BOUNDS, OP_KIND, SIZES } from '../../pq-protocol/constants.mjs';
import { checkGasBounds } from '../../pq-protocol/evidence.mjs';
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

function independentEip7623Floor(calldataHex) {
  const bytes = hexToBytes(calldataHex);
  let zeroBytes = 0n;
  let nonZeroBytes = 0n;
  for (const b of bytes) {
    if (b === 0) zeroBytes += 1n;
    else nonZeroBytes += 1n;
  }
  const tokens = zeroBytes + 4n * nonZeroBytes;
  return {
    byteLen: bytes.length,
    zeroBytes,
    nonZeroBytes,
    tokens,
    floorGas: 21_000n + 10n * tokens,
  };
}

function keygenBundle(signerBin, tmp, prefix, passFile) {
  const dailyKs = join(tmp, `${prefix}-daily.ks.json`);
  const recoveryKs = join(tmp, `${prefix}-recovery.ks.json`);
  const out = JSON.parse(
    execFileSync(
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
    )
  );
  return {
    dailyKs,
    recoveryKs,
    dailyPk: out.daily.publicKey,
    recoveryPk: out.recovery.publicKey,
  };
}

function signIntent(signerBin, tmp, name, intent, extraFlags, passFile) {
  const intentPath = join(tmp, `${name}-intent.json`);
  const signedPath = join(tmp, `${name}-signed.json`);
  writeFileSync(intentPath, JSON.stringify(intent, null, 2));
  execFileSync(
    signerBin,
    ['sign', '--intent-file', intentPath, '--out-file', signedPath, '--pass-file', passFile, '--yes', ...extraFlags],
    { encoding: 'utf8' }
  );
  return JSON.parse(readFileSync(signedPath, 'utf8'));
}

test('EIP-7623 calldata floor & gasBounds cover pay, rotate, startRecovery, and cancelRecovery on Anvil Prague', async () => {
  const signerBin = ensureSignerBinary();
  ensureContractsBuilt();

  const tmp = mkdtempSync(join(tmpdir(), 'blacksmith-eip7623-'));
  let anvilProc = null;

  try {
    const passFile = join(tmp, 'pass.txt');
    writeFileSync(passFile, 'eip7623-test-passphrase\n', { mode: 0o600 });
    chmodSync(passFile, 0o600);

    // 3 distinct SLH-DSA-SHA2-128s key bundles: initial (k0), rotated (k1), recovery target (k2)
    const k0 = keygenBundle(signerBin, tmp, 'k0', passFile);
    const k1 = keygenBundle(signerBin, tmp, 'k1', passFile);
    const k2 = keygenBundle(signerBin, tmp, 'k2', passFile);

    // Start Anvil with Prague hardfork (EIP-7623 active)
    const port = await findFreePort();
    const rpcUrl = `http://127.0.0.1:${port}`;
    anvilProc = spawn(
      ANVIL,
      ['--hardfork', 'prague', '--chain-id', '1', '--port', String(port), '--silent'],
      { stdio: 'ignore' }
    );
    await waitForAnvil(rpcUrl);

    const accounts = await rpc(rpcUrl, 'eth_accounts');
    const deployer = accounts[0];
    const headBlock = await rpc(rpcUrl, 'eth_getBlockByNumber', ['latest', false]);
    const blockGasLimit = BigInt(headBlock.gasLimit);
    const blockTs = Number.parseInt(headBlock.timestamp, 16);

    // Deploy SLHDSASHA2128sOpt + PQVaultFactory + PQVault
    const verifierTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      {
        from: deployer,
        data: readArtifactBytecode('contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json'),
        gas: '0x500000',
      },
    ]);
    const verifierAddr = (await waitReceipt(rpcUrl, verifierTx)).contractAddress;

    const factoryArgs = execFileSync(
      CAST,
      ['abi-encode', 'constructor(address,bytes32)', verifierAddr, FIRST_RELEASE_PROFILE_ID],
      { encoding: 'utf8' }
    )
      .trim()
      .replace(/^0x/, '');
    const factoryTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      {
        from: deployer,
        data:
          readArtifactBytecode('contracts-pq/out/PQVaultFactory.sol/PQVaultFactory.json') +
          factoryArgs,
        gas: '0x500000',
      },
    ]);
    const factoryAddr = (await waitReceipt(rpcUrl, factoryTx)).contractAddress;

    const salt = '0x' + '76'.repeat(32);
    const vault = execFileSync(
      CAST,
      [
        'call',
        '--rpc-url',
        rpcUrl,
        factoryAddr,
        'predictVault(bytes32,bytes32,bytes32)(address)',
        k0.dailyPk,
        k0.recoveryPk,
        salt,
      ],
      { encoding: 'utf8' }
    ).trim();

    const createData = execFileSync(
      CAST,
      ['calldata', 'createVault(bytes32,bytes32,bytes32)', k0.dailyPk, k0.recoveryPk, salt],
      { encoding: 'utf8' }
    ).trim();
    const createRcpt = await waitReceipt(
      rpcUrl,
      await rpc(rpcUrl, 'eth_sendTransaction', [{ from: deployer, to: factoryAddr, data: createData, gas: '0x500000' }])
    );
    assert.equal(createRcpt.status, '0x1');

    // Fund vault with 2 ETH
    const fundRcpt = await waitReceipt(
      rpcUrl,
      await rpc(rpcUrl, 'eth_sendTransaction', [
        { from: deployer, to: vault, value: '0x' + (2n * 10n ** 18n).toString(16), gas: '0x10000' },
      ])
    );
    assert.equal(fundRcpt.status, '0x1');

    const pqHandlers = createPqHandlers(async (_chain, fn) =>
      fn({ rpc: rpcUrl, chainId: 1, exclusive: true })
    );

    async function verifyAndExecute(label, opKind, envelope, expectedSigCount) {
      const validated = validateSignedEnvelope(envelope);
      assert.equal(validated.signatures.length, expectedSigCount);
      for (const sig of validated.signatures) {
        assert.equal(hexToBytes(sig).length, SIZES.SIG_LEN, `${label} signature must be 7856 bytes`);
      }

      const { method, calldata } = encodeEnvelopeCall(validated);
      const math = independentEip7623Floor(calldata);
      assert.ok(
        math.byteLen > expectedSigCount * SIZES.SIG_LEN,
        `${label} calldata (${math.byteLen}B) must carry ${expectedSigCount} x 7856B SLH-DSA sigs`
      );
      assert.equal(
        computeEip7623Floor(calldata),
        math.floorGas,
        `${label}: computeEip7623Floor must match 21000 + 10*(zero + 4*nonZero)`
      );

      const estHex = await rpc(rpcUrl, 'eth_estimateGas', [{ from: deployer, to: vault, data: calldata }]);
      const estGas = BigInt(estHex);
      const bounds = checkGasBounds(opKind, calldata, estGas);

      assert.equal(bounds.floorGas, math.floorGas, `${label}: gasBounds floorGas matches EIP-7623`);
      assert.equal(bounds.withinBounds, true, `${label}: estGas ${estGas} & floor ${math.floorGas} within ceiling ${bounds.effectiveCeiling}`);
      assert.ok(bounds.effectiveCeiling <= GAS_BOUNDS.EIP7825_70PCT_CEILING, `${label}: ceiling <= EIP-7825 70% cap`);
      assert.ok(bounds.effectiveCeiling < blockGasLimit, `${label}: ceiling < block gas limit ${blockGasLimit}`);

      const txHash = await rpc(rpcUrl, 'eth_sendTransaction', [
        { from: deployer, to: vault, data: calldata, gas: '0x' + bounds.effectiveCeiling.toString(16) },
      ]);
      const receipt = await waitReceipt(rpcUrl, txHash);
      assert.equal(receipt.status, '0x1', `${label} (${method}) must succeed on Anvil Prague`);

      const actualGasUsed = BigInt(receipt.gasUsed);
      assert.ok(
        actualGasUsed >= math.floorGas,
        `${label}: Prague gasUsed (${actualGasUsed}) must be >= EIP-7623 floor (${math.floorGas})`
      );
      assert.ok(
        actualGasUsed <= bounds.effectiveCeiling,
        `${label}: Prague gasUsed (${actualGasUsed}) must be <= gasBounds ceiling (${bounds.effectiveCeiling})`
      );
      assert.ok(
        actualGasUsed < blockGasLimit,
        `${label}: Prague gasUsed (${actualGasUsed}) must stay below block gas limit (${blockGasLimit})`
      );

      return { method, byteLen: math.byteLen, floorGas: math.floorGas, estGas, actualGasUsed };
    }

    // 1. PAY (1 SLH-DSA signature, ~8.1 KB calldata, ordinary 5M gas ceiling)
    const payDraft = JSON.parse(
      await pqHandlers.pq_draft_intent({
        op_kind: 'PAY',
        vault,
        key_epoch: 0,
        sequence: 0,
        valid_from: blockTs - 10,
        valid_until: blockTs + 1800,
        legs: [{ recipient: '0x000000000000000000000000000000000000b001', amount_eth: '0.25' }],
      })
    );
    const payEnv = signIntent(
      signerBin,
      tmp,
      'pay',
      payDraft.intent,
      ['--daily-keystore', k0.dailyKs],
      passFile
    );
    const payExplain = await pqHandlers.pq_explain_envelope({ envelope: payEnv });
    assert.match(payExplain, /EIP-7623 calldata floor/i);
    await verifyAndExecute('pay', OP_KIND.PAY, payEnv, 1);

    // 2. ROTATE (CHANGE_MASK.BOTH = 4 SLH-DSA signatures, ~32 KB calldata, heavy 10M gas ceiling)
    const rotDraft = JSON.parse(
      await pqHandlers.pq_draft_intent({
        op_kind: 'ROTATE',
        vault,
        key_epoch: 0,
        sequence: 0,
        valid_from: blockTs - 10,
        valid_until: blockTs + 86400,
        change_mask: CHANGE_MASK.BOTH,
        new_daily_pk: k1.dailyPk,
        new_recovery_pk: k1.recoveryPk,
      })
    );
    const rotEnv = signIntent(
      signerBin,
      tmp,
      'rotate',
      rotDraft.intent,
      [
        '--daily-keystore',
        k0.dailyKs,
        '--recovery-keystore',
        k0.recoveryKs,
        '--new-daily-keystore',
        k1.dailyKs,
        '--new-recovery-keystore',
        k1.recoveryKs,
      ],
      passFile
    );
    await verifyAndExecute('rotate', OP_KIND.ROTATE, rotEnv, 4);

    // 3. START_RECOVERY (3 SLH-DSA signatures, ~24 KB calldata, heavy 10M gas ceiling; epoch is now 1)
    const startDraft = JSON.parse(
      await pqHandlers.pq_draft_intent({
        op_kind: 'START_RECOVERY',
        vault,
        key_epoch: 1,
        sequence: 0,
        valid_from: blockTs - 10,
        valid_until: blockTs + 86400,
        new_daily_pk: k2.dailyPk,
        new_recovery_pk: k2.recoveryPk,
      })
    );
    const startEnv = signIntent(
      signerBin,
      tmp,
      'start-recovery',
      startDraft.intent,
      [
        '--recovery-keystore',
        k1.recoveryKs,
        '--new-daily-keystore',
        k2.dailyKs,
        '--new-recovery-keystore',
        k2.recoveryKs,
      ],
      passFile
    );
    await verifyAndExecute('startRecovery', OP_KIND.START_RECOVERY, startEnv, 3);

    // Read onchain pendingRecovery().pendingId
    const prHex = await rpc(rpcUrl, 'eth_call', [{ to: vault, data: VAULT_SELECTORS.pendingRecovery }, 'latest']);
    const pending = decodePendingRecovery(prHex);
    assert.equal(pending.active, true);

    // 4. CANCEL_RECOVERY (1 SLH-DSA signature, ~8.1 KB calldata, ordinary 5M gas ceiling; startRecovery bumped epoch to 2)
    const cancelDraft = JSON.parse(
      await pqHandlers.pq_draft_intent({
        op_kind: 'CANCEL_RECOVERY',
        vault,
        key_epoch: 2,
        sequence: Number(pending.startSeq),
        valid_from: blockTs - 10,
        valid_until: blockTs + 86400,
        pending_id: pending.pendingId,
      })
    );
    const cancelEnv = signIntent(
      signerBin,
      tmp,
      'cancel-recovery',
      cancelDraft.intent,
      ['--recovery-keystore', k1.recoveryKs],
      passFile
    );
    await verifyAndExecute('cancelRecovery', OP_KIND.CANCEL_RECOVERY, cancelEnv, 1);
  } finally {
    if (anvilProc) {
      anvilProc.kill('SIGTERM');
    }
    rmSync(tmp, { recursive: true, force: true });
  }
});
