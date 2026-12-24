#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createConnection } from 'node:net';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { ANVIL_EOA, jrpc, seedFork, waitForRpc, forkMinedFromBlock } from './seed.mjs';
import { scriptJson, serveUiRoot } from './serve.mjs';
import { redactRpcLogs, rpcHostname } from './rpc-logs.mjs';
import { CHAINS } from '../kernel.mjs';
import { loadRepoEnv } from './env.mjs';

loadRepoEnv();

const here = fileURLToPath(new URL('.', import.meta.url));
const uiRoot = resolve(here, '..');
const FORK_PORT = Number(process.env.FORK_PORT || 8545);
const UI_PORT = Number(process.env.ONCHAIN_UI_PORT || 8765);
const forkRpc = `http://127.0.0.1:${FORK_PORT}`;
const uiOrigin = `http://127.0.0.1:${UI_PORT}`;
const ETH_RPCS = CHAINS[1].rpcs;
const BASE_RPCS = CHAINS[8453].rpcs;

function forkChain() {
  const a = String(process.env.FORK_CHAIN || process.argv[2] || '1').toLowerCase();
  return a === '8453' || a === 'base' ? 8453 : 1;
}

function forkUrls(chain) {
  if (chain === 8453) {
    const pinned = process.env.BASE_RPC_URL || process.env.BASE_RPC;
    return pinned ? [pinned] : BASE_RPCS;
  }
  const pinned = process.env.ETH_RPC_URL || process.env.MAINNET_RPC_URL;
  return pinned ? [pinned] : ETH_RPCS;
}

async function forkBlock(url) {
  if (process.env.FORK_BLOCK) return Number(process.env.FORK_BLOCK);
  const latest = Number(await jrpc(url, 'eth_blockNumber', [], 15000));
  // public nodes 400/timeout on exact head; 64-block lag is enough for a playground.
  return Math.max(0, latest - 64);
}

const kids = [];
let forkPage = null;

function waitForAnvil(child) {
  const lines = createInterface({ input: child.stdout });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new Error('Anvil did not announce its listening port.')), 120000);
    const onLine = (line) => {
      if (line.trim() === `Listening on 127.0.0.1:${FORK_PORT}`) finish();
    };
    const onExit = (code, signal) => finish(new Error('Anvil exited before listening: ' + (code ?? signal)));
    function finish(error) {
      clearTimeout(timer);
      child.off('exit', onExit);
      child.off('error', finish);
      lines.off('line', onLine);
      if (error) reject(error);
      else resolve();
    }
    child.once('exit', onExit);
    child.once('error', finish);
    lines.on('line', onLine);
  });
}

function shutdown(code = 0) {
  process.exit(typeof code === 'number' ? code : 0);
}

process.on('exit', () => {
  for (const c of kids) {
    try {
      c.kill('SIGTERM');
    } catch {
    }
  }
});
process.on('SIGINT', () => shutdown(0));
process.on('SIGHUP', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));

function patchIndex(html, fork) {
  const rpcKey = fork.chainId === '0x2105' ? 'v1w-rpc-8453' : 'v1w-rpc-1';
  const inject = `<script>window.__V1_FORK__=${scriptJson(fork)};localStorage.setItem('${rpcKey}', window.__V1_FORK__.rpc);</script>
<script src="/dev/injected-wallet.js"></script>
`;
  const src = '<script type="module" src="./app.mjs"></script>';
  if (html.includes(src)) return html.replace(src, () => inject + src);
  const tag = '<script type="module">';
  const i = html.indexOf(tag);
  return i === -1 ? html : html.slice(0, i) + inject + html.slice(i);
}

function serveUi() {
  return serveUiRoot({
    uiRoot,
    port: UI_PORT,
    host: '127.0.0.1',
    patchIndexHtml: (html) => patchIndex(html, forkPage),
  });
}

function portOpen(port) {
  return new Promise((resolve) => {
    const s = createConnection({ port, host: '127.0.0.1' }, () => {
      s.end();
      resolve(true);
    });
    s.on('error', () => resolve(false));
  });
}

async function main() {
  const chain = forkChain();
  const wantHex = chain === 8453 ? '0x2105' : '0x1';
  const label = chain === 8453 ? 'Base' : 'Ethereum';
  if (await portOpen(FORK_PORT)) throw new Error(`Fork port ${FORK_PORT} is occupied. Stop that process or choose another FORK_PORT.`);
  let lastErr;
  for (const url of forkUrls(chain)) {
    if (await portOpen(FORK_PORT)) throw new Error(`Fork port ${FORK_PORT} became occupied.`);
    let block;
    try {
      block = await forkBlock(url);
    } catch (e) {
      lastErr = e;
      console.error('Cannot read fork block from', rpcHostname(url));
      continue;
    }
    console.log('starting anvil fork of', label, 'via', rpcHostname(url), '@', block);
    const child = spawn(
      'anvil',
      [
        '--fork-url',
        url,
        '--fork-block-number',
        String(block),
        '--chain-id',
        String(chain),
        '--accounts',
        '20',
        '--host',
        '127.0.0.1',
        '--port',
        String(FORK_PORT),
        '--gas-limit',
        '60000000',
      ],
      { cwd: uiRoot, stdio: ['ignore', 'pipe', 'ignore'] }
    );
    kids.push(child);
    try {
      await waitForAnvil(child);
      await waitForRpc(forkRpc, 8, wantHex);
      if (child.exitCode !== null || child.signalCode !== null) throw new Error('Anvil stopped during startup.');
      lastErr = null;
      break;
    } catch (e) {
      lastErr = e;
      try {
        child.kill('SIGTERM');
      } catch {
      }
      for (let i = 0; i < 20 && (await portOpen(FORK_PORT)); i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  }
  if (lastErr) throw lastErr;
  const seeded = await seedFork(forkRpc);
  forkPage = {
    rpc: forkRpc,
    eoa: ANVIL_EOA,
    chainId: wantHex,
    tokens: seeded.tokens,
    fromBlock: await forkMinedFromBlock(forkRpc),
  };
  await serveUi();

  console.log(`
Local fork is up.

  Anvil RPC     ${forkRpc}   chainId ${chain} (${label})
  Wallet UI     ${uiOrigin}/

  EOA           ${ANVIL_EOA}
  Kernel        ${seeded.aa}  ${seeded.created ? '(created on fork)' : '(already deployed)'}
  Kernel ETH    ${seeded.eth} wei
  EP deposit    ${seeded.ep} wei
  USDC          ${seeded.usdc}  ${seeded.usdcOk ? '' : '(whale transfer skipped)'}
  Seeded ERC-20 ${seeded.tokens.length}  (${chain === 1 ? 'mainnet gifts + ' : ''}ToyERC20 across decimals 0–36)

Open the wallet UI, Connect — the token list should fill without pasting.
`);
}

main().catch((e) => {
  console.error(redactRpcLogs(e.message || e, forkUrls(forkChain())));
  shutdown(1);
});
