/**
 * Live Browser + Injected EIP-1193 Wallet + Running 127.0.0.1 `blacksmith-signer daemon` + Anvil E2E Test.
 *
 * Drives the built `onchain-ui/dist/index.html` in headless Chrome via CDP:
 * 1. Deploys real SLHDSASHA2128sOpt, PQVaultFactory, and PQVault on local Anvil (chainId 1) and funds it.
 * 2. Starts real Rust `blacksmith-signer daemon` on 127.0.0.1 with per-session Bearer token and TerminalApprover.
 * 3. Connects injected wallet, opens Protected (PQ) tab, inspects vault -> `Verified`.
 * 4. Drafts a PAY intent, verifies bad Bearer token fails cleanly (401), then signs via real localhost daemon.
 * 5. Submits outer tx to Anvil via connected wallet and verifies recipient ETH balance + `ordinarySeq == 1`.
 * 6. Forces `Disputed` chain evidence (expected code-hash mismatch) and verifies submission is blocked.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { ETHEREUM_L1_GENESIS_HASH } from '../../pq-protocol/evidence.mjs';
import { confirmDestination, localVault } from '../pq-create2.mjs';
import { VAULT_SELECTORS } from '../../pq-protocol/abi.mjs';
import { FIRST_RELEASE_VERIFIER_ADDRESS, FIRST_RELEASE_FACTORY_ADDRESS, FIRST_RELEASE_PROFILE_ID } from '../../pq-protocol/manifest.mjs';
import { hexToBytes } from '../../pq-protocol/codec.mjs';
import { keccak256 } from '../keccak.mjs';
import { launchChrome } from './chrome.mjs';
import { serveHtml } from './serve.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const uiRoot = resolve(here, '..');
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
  if (json.error) throw new Error(`RPC ${method} failed: ${JSON.stringify(json.error)}`);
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
  for (let i = 0; i < 50; i++) {
    try {
      if ((await rpc(url, 'eth_chainId')) === '0x1') return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('anvil did not start in time');
}

function ensureSignerBinary() {
  const debugBin = join(repoRoot, 'signer/target/debug/blacksmith-signer');
  execFileSync('cargo', ['build', '--locked', '-p', 'pq-cli'], {
    cwd: join(repoRoot, 'signer'),
    stdio: 'pipe',
  });
  assert.ok(existsSync(debugBin), 'blacksmith-signer binary not built');
  return debugBin;
}

function ensureContractsBuilt() {
  const artifact = join(repoRoot, 'contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json');
  execFileSync(FORGE, ['build'], { cwd: join(repoRoot, 'contracts-pq'), stdio: 'pipe' });
  assert.ok(existsSync(artifact), 'contracts-pq artifacts missing');
}

function readArtifactBytecode(relPath) {
  return JSON.parse(readFileSync(join(repoRoot, relPath), 'utf8')).bytecode.object;
}

function startSignerDaemon(signerBin, { port, origin, dailyKs, passFile }) {
  return new Promise((resolveDaemon, rejectDaemon) => {
    const proc = spawn(
      signerBin,
      [
        'daemon',
        '--port',
        String(port),
        '--origin',
        origin,
        '--daily-keystore',
        dailyKs,
        '--pass-file',
        passFile,
      ],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );

    let stdoutBuf = '';
    let stderrBuf = '';
    let settled = false;
    let approvals = 0;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        proc.kill('SIGKILL');
        rejectDaemon(new Error(`daemon startup timeout\nstdout: ${stdoutBuf}\nstderr: ${stderrBuf}`));
      }
    }, 10000);

    proc.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      if (!settled) {
        const end = stdoutBuf.indexOf('}');
        if (end !== -1) {
          try {
            const banner = JSON.parse(stdoutBuf.slice(0, end + 1));
            if (banner.status === 'listening' && banner.addr && banner.bearerToken) {
              settled = true;
              clearTimeout(timer);
              resolveDaemon({
                proc,
                addr: banner.addr,
                bearerToken: banner.bearerToken,
                getApprovals: () => approvals,
              });
            }
          } catch {
            // wait for complete JSON
          }
        }
      }
    });

    proc.stderr.on('data', (chunk) => {
      const s = chunk.toString('utf8');
      stderrBuf += s;
      while (approvals < stderrBuf.split('Type APPROVE to sign:').length - 1) {
        approvals += 1;
        proc.stdin.write('APPROVE\n');
      }
    });

    proc.on('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        rejectDaemon(new Error(`daemon exited early (${code})\nstderr: ${stderrBuf}`));
      }
    });
  });
}

async function withChrome(url, fn) {
  const dbgPort = await findFreePort();
  const chrome = launchChrome('pq-browser-e2e-', [`--remote-debugging-port=${dbgPort}`, url]);
  let ws;
  const pending = new Map();
  try {
    let wsUrl = '';
    const t0 = Date.now();
    while (Date.now() - t0 < 10000) {
      try {
        const pages = await fetch(`http://127.0.0.1:${dbgPort}/json/list`, {
          signal: AbortSignal.timeout(500),
        }).then((r) => r.json());
        const page = (pages || []).find(
          (p) => p.type === 'page' && p.webSocketDebuggerUrl && String(p.url || '').startsWith(url)
        );
        if (page) {
          wsUrl = page.webSocketDebuggerUrl;
          break;
        }
      } catch {
        // retry
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(wsUrl, 'Chrome DevTools endpoint did not become ready');

    ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
      ws.addEventListener('open', res);
      ws.addEventListener('error', () => rej(new Error('CDP websocket failed')));
    });

    let msgId = 0;
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && pending.has(msg.id)) {
        const { resolve: res, reject: rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message || 'CDP error'));
        else res(msg.result);
      }
    });

    const send = (method, params = {}) =>
      new Promise((res, rej) => {
        const id = ++msgId;
        pending.set(id, { resolve: res, reject: rej });
        ws.send(JSON.stringify({ id, method, params }));
      });

    const js = async (expression) => {
      const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (r?.exceptionDetails) {
        const desc = r.exceptionDetails.exception?.description || r.exceptionDetails.text || expression;
        throw new Error(`Browser JS exception: ${desc}`);
      }
      return r?.result?.value;
    };

    const waitJs = async (expression, ms = 20000) => {
      const deadline = Date.now() + ms;
      while (Date.now() < deadline) {
        const v = await js(expression);
        if (v) return v;
        await new Promise((r) => setTimeout(r, 150));
      }
      throw new Error(`waitJs timeout after ${ms}ms: ${expression}`);
    };

    await send('Runtime.enable');
    await send('Page.enable');
    await fn({ js, waitJs });
  } finally {
    try {
      ws?.close();
    } catch {
      // ignore
    }
    await chrome.close();
  }
}

test('Live Browser E2E: dist/index.html + injected EIP-1193 wallet + 127.0.0.1 pq-daemon + Anvil PQVault', async () => {
  const signerBin = ensureSignerBinary();
  ensureContractsBuilt();

  const distPath = join(uiRoot, 'dist/index.html');
  assert.ok(existsSync(distPath), 'onchain-ui/dist/index.html must be built');
  const distHtml = readFileSync(distPath, 'utf8');
  const walletJs = readFileSync(join(here, 'injected-wallet.js'), 'utf8');

  const tmp = mkdtempSync(join(tmpdir(), 'blacksmith-pq-browser-'));
  let anvilProc = null;
  let rpcProxy = null;
  let daemon = null;
  let uiServer = null;

  try {
    // 1. Keygen real SLH-DSA-SHA2-128s daily + recovery keys
    const passFile = join(tmp, 'pass.txt');
    writeFileSync(passFile, 'browser-e2e-passphrase-2026\n', { mode: 0o600 });
    chmodSync(passFile, 0o600);

    const dailyKs = join(tmp, 'daily.keystore.json');
    const recoveryKs = join(tmp, 'recovery.keystore.json');
    const keygen = JSON.parse(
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
    const dailyPk = keygen.daily.publicKey;
    const recoveryPk = keygen.recovery.publicKey;

    // 2. Start local Anvil (chainId == 1) and deploy SLHDSASHA2128sOpt + PQVaultFactory + PQVault
    const anvilPort = await findFreePort();
    const rpcUrl = `http://127.0.0.1:${anvilPort}`;
    anvilProc = spawn(ANVIL, ['--chain-id', '1', '--port', String(anvilPort), '--silent'], {
      stdio: 'ignore',
    });
    await waitForAnvil(rpcUrl);

    const accounts = await rpc(rpcUrl, 'eth_accounts');
    const deployer = accounts[0];
    const recipient = '0x000000000000000000000000000000000000c0de';

    const verifierTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      {
        from: deployer,
        data: readArtifactBytecode('contracts-pq/out/SLHDSASHA2128sOpt.sol/SLHDSASHA2128sOpt.json'),
        gas: '0x500000',
      },
    ]);
    const verifierReceipt = await waitReceipt(rpcUrl, verifierTx);
    assert.equal(verifierReceipt.status, '0x1', 'verifier deploy failed');
    const verifierAddr = verifierReceipt.contractAddress;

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
    const factoryReceipt = await waitReceipt(rpcUrl, factoryTx);
    assert.equal(factoryReceipt.status, '0x1', 'factory deploy failed');
    const factoryAddr = factoryReceipt.contractAddress;

    const salt = '0x' + '77'.repeat(32);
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
      ['calldata', 'createVault(bytes32,bytes32,bytes32)', dailyPk, recoveryPk, salt],
      { encoding: 'utf8' }
    ).trim();
    const createTx = await rpc(rpcUrl, 'eth_sendTransaction', [
      { from: deployer, to: factoryAddr, data: createData, gas: '0x500000' },
    ]);
    const createReceipt = await waitReceipt(rpcUrl, createTx);
    assert.equal(createReceipt.status, '0x1', 'createVault failed');

    // Fund PQVault with 2 ETH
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

    const deployedCode = await rpc(rpcUrl, 'eth_getCode', [predictedVault, 'latest']);
    const deployedCodeHash = keccak256(hexToBytes(deployedCode));

    // Tiny local RPC proxy over Anvil so block 0x0 reports Ethereum L1 genesis hash (matching a mainnet fork)
    rpcProxy = createHttpServer((req, res) => {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'POST, OPTIONS',
          'access-control-allow-headers': 'content-type',
        });
        res.end();
        return;
      }
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', async () => {
        try {
          const raw = Buffer.concat(chunks).toString('utf8');
          const parsed = JSON.parse(raw);
          if (parsed.method === 'eth_getBlockByNumber' && parsed.params?.[0] === '0x0') {
            const payload = JSON.stringify({
              jsonrpc: '2.0',
              id: parsed.id,
              result: { number: '0x0', hash: ETHEREUM_L1_GENESIS_HASH },
            });
            res.writeHead(200, {
              'content-type': 'application/json',
              'access-control-allow-origin': '*',
              'access-control-allow-headers': 'content-type',
            });
            res.end(payload);
            return;
          }
          const upstream = await fetch(rpcUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: raw,
          });
          const text = await upstream.text();
          res.writeHead(upstream.status, {
            'content-type': 'application/json',
            'access-control-allow-origin': '*',
            'access-control-allow-headers': 'content-type',
          });
          res.end(text);
        } catch (err) {
          res.writeHead(500);
          res.end(String(err));
        }
      });
    });
    await new Promise((r) => rpcProxy.listen(0, '127.0.0.1', r));
    const proxyRpcUrl = `http://127.0.0.1:${rpcProxy.address().port}`;

    // 3. Serve built onchain-ui/dist/index.html with injected EIP-1193 wallet pointing to Anvil proxy
    const forkCfg = { rpc: proxyRpcUrl, rpcEth: proxyRpcUrl, eoa: deployer, tokens: [], fromBlock: 9e15 };
    const bootScript = `<script>window.__V1_FORK__=${JSON.stringify(forkCfg)};try{localStorage.setItem('v1w-rpc-1',${JSON.stringify(proxyRpcUrl)});}catch{}</script><script>${walletJs}</script>`;
    const patchedDist = distHtml.includes('</head>')
      ? distHtml.replace('</head>', `${bootScript}</head>`)
      : bootScript + distHtml;

    uiServer = await serveHtml(patchedDist);
    const uiOrigin = `http://127.0.0.1:${uiServer.port}`;

    // 4. Start real Rust `blacksmith-signer daemon` bound to 127.0.0.1 with strict Origin = uiOrigin
    const daemonPort = await findFreePort();
    daemon = await startSignerDaemon(signerBin, {
      port: daemonPort,
      origin: uiOrigin,
      dailyKs,
      passFile,
    });
    const daemonUrl = `http://${daemon.addr}`;

    // 5. Drive headless Chrome through the full browser PQ Protected Account flow
    await withChrome(`${uiOrigin}/`, async ({ js, waitJs }) => {
      await waitJs(`document.readyState === 'complete' && !!document.getElementById('connectLand')`);
      await js(`document.getElementById('connectLand').click()`);
      await waitJs(`document.body.classList.contains('on')`, 20000);

      // Open Protected (PQ) tab (dist minifier mangles class/id panel-pq, so match via aria-labelledby)
      await js(`document.getElementById('tab-pq').click()`);
      await waitJs(`!document.querySelector('[aria-labelledby="tab-pq"]')?.hidden`);

      // Verify step buttons start disabled before draft/signed envelope and inline blur validation works
      const initState = await js(`(() => {
        const v = document.getElementById('pqVaultIn');
        v.value = 'not-an-address';
        v.dispatchEvent(new Event('blur'));
        const res = {
          handoffDisabled: document.getElementById('pqHandoffBtn')?.disabled,
          submitDisabled: document.getElementById('pqSubmitBtn')?.disabled,
          vaultErrHidden: document.getElementById('pqVaultErr')?.hidden,
          vaultInvalid: v.getAttribute('aria-invalid'),
        };
        v.value = '';
        v.dispatchEvent(new Event('input', { bubbles: true }));
        return res;
      })()`);
      assert.equal(initState.handoffDisabled, true, 'Send to signer must stay disabled before drafting');
      assert.equal(initState.submitDisabled, true, 'Submit must stay disabled before SignedEnvelope is loaded');
      assert.equal(initState.vaultErrHidden, false, 'Invalid PQVault address must show inline error on blur');
      assert.equal(initState.vaultInvalid, 'true', 'Invalid PQVault address must set aria-invalid');

      // Inspect deployed PQVault with matching expected runtime codeHash -> must classify as Verified
      await js(`(() => {
        const v = document.getElementById('pqVaultIn');
        v.value = ${JSON.stringify(predictedVault)};
        v.dispatchEvent(new Event('input', { bubbles: true }));
        const ch = document.getElementById('pqCodeHashIn');
        ch.value = ${JSON.stringify(deployedCodeHash)};
        ch.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('pqInspectBtn').click();
      })()`);
      await waitJs(`document.getElementById('pqEvBadge')?.dataset?.state === 'verified'`, 15000);

      const inspected = await js(`(() => {
        const receiveToggle = document.getElementById('pqReceiveToggle');
        const setupCollapsed = Boolean(document.getElementById('pqSetupBox')?.hidden);
        const receiveBefore = Boolean(document.getElementById('pqReceiveBox')?.hidden);
        receiveToggle.click();
        const receiveAfter = Boolean(document.getElementById('pqReceiveBox')?.hidden);
        return {
          badge: document.getElementById('pqEvBadge')?.textContent,
          balance: document.getElementById('pqBalance')?.textContent || '',
          setupCollapsed,
          receiveToggleVisible: !receiveToggle.hidden,
          receiveBefore,
          receiveAfter,
          gridText: document.getElementById('pqStatusGrid')?.textContent || '',
        };
      })()`);
      assert.equal(inspected.badge, 'Custom code hash');
      assert.match(inspected.balance, /2\s*ETH/);
      assert.equal(inspected.setupCollapsed, true, 'Vault & signer settings must auto-collapse when Verified');
      assert.equal(inspected.receiveToggleVisible, true);
      assert.equal(inspected.receiveBefore, true, 'Receive panel starts collapsed until clicked');
      assert.equal(inspected.receiveAfter, false, 'Clicking Receive opens verified receive address');
      assert.match(inspected.gridText, /ord 0/);

      // Draft a single-recipient PAY intent (0.25 ETH to recipient)
      await js(`(() => {
        const to = document.getElementById('pqToIn');
        const amt = document.getElementById('pqAmtIn');
        to.value = ${JSON.stringify(recipient)};
        amt.value = '0.25';
        to.dispatchEvent(new Event('input', { bubbles: true }));
        amt.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('pqDraftBtn').click();
      })()`);
      await waitJs(`(document.getElementById('pqDraftOut')?.value || '').includes('BKVLT001')`);

      // Failure path 1: bad Bearer token must be rejected by 127.0.0.1 daemon (401)
      await js(`(() => {
        document.getElementById('pqSignerUrl').value = ${JSON.stringify(daemonUrl)};
        document.getElementById('pqSignerToken').value = 'bad-token-00000000000000000000000000000000';
        document.getElementById('pqHandoffBtn').click();
      })()`);
      await waitJs(
        `document.getElementById('note')?.className.includes('err') && /401|unauthorized/i.test(document.getElementById('note')?.textContent || '')`,
        10000
      );
      const signedAfterBadToken = await js(`document.getElementById('pqSignedIn')?.value || ''`);
      assert.equal(signedAfterBadToken, '', 'bad Bearer token must not populate SignedEnvelope');

      // Happy path: real session Bearer token -> daemon approval boundary -> verified SignedEnvelope
      await js(`(() => {
        document.getElementById('pqSignerToken').value = ${JSON.stringify(daemon.bearerToken)};
        document.getElementById('pqHandoffBtn').click();
      })()`);
      // Match the signer handoff deadline in pq-bridge.mjs on CPU-constrained runners.
      await waitJs(`(document.getElementById('pqSignedIn')?.value || '').includes('"signatures"')`, 120000);
      assert.equal(daemon.getApprovals(), 1, 'daemon TerminalApprover must be invoked exactly once');
      const signedEnvelopeText = await js(`document.getElementById('pqSignedIn').value`);

      // Submit outer tx via connected EOA wallet to Anvil
      await js(`document.getElementById('pqSubmitBtn').click()`);
      await waitJs(
        `document.getElementById('note')?.className.includes('ok') && /Submitted outer tx/i.test(document.getElementById('note')?.textContent || '')`,
        20000
      );

      // Verify onchain ETH transfer and ordinarySeq == 1
      const recipBalHex = await rpc(rpcUrl, 'eth_getBalance', [recipient, 'latest']);
      assert.equal(BigInt(recipBalHex), 25n * 10n ** 16n, 'recipient must receive exact 0.25 ETH');

      const seqAfter = execFileSync(
        CAST,
        ['call', '--rpc-url', rpcUrl, predictedVault, 'ordinarySeq()(uint64)'],
        { encoding: 'utf8' }
      ).trim();
      assert.equal(seqAfter, '1', 'ordinarySeq must advance to 1 onchain');

      // Link-or-Wait retry guardrail E2E: simulate an in-flight submitted op at ordinarySeq 1
      await js(`(() => {
        const key = 'v1w-pq-journal-v1-' + ${JSON.stringify(predictedVault.toLowerCase())};
        const farFuture = Math.floor(Date.now() / 1000) + 3600;
        localStorage.setItem(key, JSON.stringify([
          { id: '0xinflight01', kind: 'PQVault.pay', status: 'submitted', sequence: 1, validUntil: farFuture }
        ]));
        document.getElementById('pqInspectBtn').click();
      })()`);
      await waitJs(
        `!document.getElementById('pqInspectBtn')?.disabled && document.getElementById('pqEvBadge')?.dataset?.state === 'verified' && /PQ Vault inspected \\(Custom code hash\\)/i.test(document.getElementById('note')?.textContent || '')`,
        15000
      );

      // 1. Ambiguous retry without explicit Link must be blocked
      await js(`(() => {
        document.getElementById('pqSeqIn').value = '';
        document.getElementById('pqToIn').value = ${JSON.stringify(recipient)};
        document.getElementById('pqAmtIn').value = '0.1';
        document.getElementById('pqDraftBtn').click();
      })()`);
      await waitJs(
        `document.getElementById('note')?.className.includes('err') && /Link/i.test(document.getElementById('note')?.textContent || '') && /Wait/i.test(document.getElementById('note')?.textContent || '')`,
        10000
      );

      // 2. Explicit Link (Sequence = 1) must succeed
      await js(`(() => {
        document.getElementById('pqSeqIn').value = '1';
        document.getElementById('pqDraftBtn').click();
      })()`);
      await waitJs(
        `document.getElementById('note')?.className.includes('ok') && /Linked to ordinarySeq 1/i.test(document.getElementById('note')?.textContent || '')`,
        10000
      );

      // 3. Explicit Wait (finalizedTimestamp >= validUntil) must allow unlinked retry
      await js(`(() => {
        const key = 'v1w-pq-journal-v1-' + ${JSON.stringify(predictedVault.toLowerCase())};
        localStorage.setItem(key, JSON.stringify([
          { id: '0xinflight01', kind: 'PQVault.pay', status: 'submitted', sequence: 1, validUntil: 1 }
        ]));
        document.getElementById('pqSeqIn').value = '';
        document.getElementById('pqDraftBtn').click();
      })()`);
      await waitJs(
        `document.getElementById('note')?.className.includes('ok') && /finalized-expired/i.test(document.getElementById('note')?.textContent || '')`,
        10000
      );

      // Failure path 2: Disputed chain evidence (wrong expected code hash) blocks submission
      await js(`(() => {
        const setup = document.getElementById('pqSetupBox');
        if (setup) setup.hidden = false;
        const box = document.getElementById('pqCodeHashBox');
        if (box) box.hidden = false;
        document.getElementById('pqCodeHashIn').value = '0x' + 'ff'.repeat(32);
        document.getElementById('pqInspectBtn').click();
      })()`);
      await waitJs(`document.getElementById('pqEvBadge')?.dataset?.state === 'disputed'`, 15000);

      await js(`(() => {
        const ta = document.getElementById('pqSignedIn');
        ta.value = ${JSON.stringify(signedEnvelopeText)};
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('pqSubmitBtn').click();
      })()`);
      await waitJs(
        `document.getElementById('note')?.className.includes('err') && /Refused: chain evidence is Disputed/i.test(document.getElementById('note')?.textContent || '')`,
        15000
      );

      // Confirm onchain state did not change after blocked Disputed submission
      const recipBalAfterBlocked = await rpc(rpcUrl, 'eth_getBalance', [recipient, 'latest']);
      assert.equal(BigInt(recipBalAfterBlocked), 25n * 10n ** 16n);
    });
  } finally {
    if (daemon?.proc) daemon.proc.kill('SIGTERM');
    if (uiServer?.server) uiServer.server.close();
    if (rpcProxy) rpcProxy.close();
    if (anvilProc) anvilProc.kill('SIGTERM');
    rmSync(tmp, { recursive: true, force: true });
  }
});


test('finalized migration evidence accepts pinned runtime and matching keys only', async () => {
  ensureContractsBuilt();
  const daily = '0x' + '11'.repeat(32);
  const recovery = '0x' + '22'.repeat(32);
  const vault = localVault(FIRST_RELEASE_FACTORY_ADDRESS, daily, recovery, '0x' + '00'.repeat(32));
  const artifact = JSON.parse(readFileSync(join(repoRoot, 'contracts-pq/out/PQVault.sol/PQVault.json')));
  const { object, immutableReferences } = artifact.deployedBytecode;
  const runtime = Buffer.from(object.slice(2), 'hex');
  const args = [FIRST_RELEASE_VERIFIER_ADDRESS, FIRST_RELEASE_PROFILE_ID];
  // Solidity orders the two immutable declarations as verifier, then profile.
  Object.values(immutableReferences).forEach((refs, i) => {
    for (const { start } of refs) Buffer.from(args[i].slice(2).padStart(64, '0'), 'hex').copy(runtime, start);
  });
  const read = async (method, params) => {
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_getBlockByNumber') return params[0] === '0x0' ? { hash: ETHEREUM_L1_GENESIS_HASH } :
      { number: '0x11', timestamp: '0x10', hash: '0x' + 'ab'.repeat(32) };
    assert.equal(params[1].requireCanonical, true);
    if (method === 'eth_getCode') return '0x' + runtime.toString('hex');
    assert.equal(params[0].to, vault);
    if (params[0].data === VAULT_SELECTORS.verifier) return '0x' + args[0].slice(2).padStart(64, '0');
    if (params[0].data === VAULT_SELECTORS.profileId) return args[1];
    assert.equal(params[0].data, VAULT_SELECTORS.vaultState);
    return daily + recovery.slice(2) + '0'.repeat(320);
  };
  const readers = [read, (...args) => read(...args)];
  await confirmDestination(readers, vault, { daily, recovery }, 17000);
  await assert.rejects(confirmDestination(readers, vault, { daily: recovery, recovery }, 17000), /keys/);
  await assert.rejects(confirmDestination(readers, vault, { daily, recovery }, 4000000), /Stale/);
});
