#!/usr/bin/env node
/**
 * One-command freeze-pin sync & check across all 8 pinned references:
 *   1. onchain-ui/host-pin.mjs
 *   2. onchain-ui/contracts/script/Deploy.s.sol
 *   3. README.md
 *   4. AGENTS.md
 *   5. docs/protected-account/delivery-register.md
 *   6. .cursor/skills/verify-blacksmith/SKILL.md
 *   7. .cursor/skills/verify-blacksmith/features/README.md
 *   8. .cursor/skills/verify-blacksmith/features/pin.md
 *
 * Usage:
 *   node onchain-ui/dev/sync-pins.mjs           # sync all pinned files from dist/index.html
 *   node onchain-ui/dev/sync-pins.mjs --build   # rebuild dist/index.html first, then sync
 *   node onchain-ui/dev/sync-pins.mjs --check   # exit 1 if any pinned file is out of sync
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keccak256 } from '../../mcp/eth-crypto.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const defaultRoot = resolve(here, '../..');
const MAX_CHUNK_BYTES = 24576;

function resolveForge() {
  const candidate = join(process.env.HOME || '', '.foundry/bin/forge');
  return existsSync(candidate) ? candidate : 'forge';
}

export function computeDistPin(repoRoot = defaultRoot) {
  const distPath = join(repoRoot, 'onchain-ui/dist/index.html');
  if (!existsSync(distPath)) {
    throw new Error(`missing freeze dist: ${distPath} (run node onchain-ui/build.mjs first)`);
  }
  const raw = readFileSync(distPath);
  const bytes = raw.length;
  const chunks = bytes === 0 ? 0 : Math.ceil(bytes / MAX_CHUNK_BYTES);
  const keccak = keccak256(raw).toLowerCase();

  const forge = spawnSync(
    resolveForge(),
    ['script', 'script/Deploy.s.sol:Deploy', '--sig', 'predictFromDist()', '--offline', '-vv'],
    { cwd: join(repoRoot, 'onchain-ui/contracts'), encoding: 'utf8' },
  );
  const out = `${forge.stdout || ''}\n${forge.stderr || ''}`;
  if (forge.status !== 0) {
    throw new Error(`forge predictFromDist failed:\n${out}`);
  }
  const hostMatch = out.match(/host: address (0x[0-9a-fA-F]{40})/);
  const keccakMatch = out.match(/pageKeccak: bytes32 (0x[0-9a-fA-F]{64})/);
  const chunksMatch = out.match(/nChunks: uint256 (\d+)/);
  if (!hostMatch || !keccakMatch || !chunksMatch) {
    throw new Error(`forge predictFromDist returned no pin:\n${out}`);
  }
  if (keccakMatch[1].toLowerCase() !== keccak) {
    throw new Error(`forge keccak ${keccakMatch[1]} != file keccak ${keccak}`);
  }
  if (Number(chunksMatch[1]) !== chunks) {
    throw new Error(`forge chunks ${chunksMatch[1]} != computed chunks ${chunks}`);
  }
  return { host: hostMatch[1], keccak, bytes, chunks };
}

function renderHostPin(pin) {
  return (
    `export const VERSION_HOST = '${pin.host}';\n` +
    `export const PAGE_KECCAK = '${pin.keccak}';\n` +
    `export const PAGE_BYTES = ${pin.bytes};\n` +
    `export const PAGE_CHUNKS = ${pin.chunks};\n\n` +
    `export function gatewayUrl(chain) {\n` +
    `  const label = chain === 8453 ? '8453' : '1';\n` +
    `  return \`https://\${VERSION_HOST}.\${label}.w3link.io/\`;\n` +
    `}\n`
  );
}

function collectKnownOldPins(repoRoot) {
  const hosts = new Set();
  const keccaks = new Set();

  const hostPinPath = join(repoRoot, 'onchain-ui/host-pin.mjs');
  if (existsSync(hostPinPath)) {
    const src = readFileSync(hostPinPath, 'utf8');
    const h = src.match(/VERSION_HOST = '(0x[0-9a-fA-F]{40})'/);
    const k = src.match(/PAGE_KECCAK = '(0x[0-9a-fA-F]{64})'/);
    if (h) hosts.add(h[1]);
    if (k) keccaks.add(k[1].toLowerCase());
  }

  const deployPath = join(repoRoot, 'onchain-ui/contracts/script/Deploy.s.sol');
  if (existsSync(deployPath)) {
    const src = readFileSync(deployPath, 'utf8');
    const h = src.match(/PUBLISHED_HOST = (0x[0-9a-fA-F]{40})/);
    const k = src.match(/PUBLISHED_KECCAK = (0x[0-9a-fA-F]{64})/);
    if (h) hosts.add(h[1]);
    if (k) keccaks.add(k[1].toLowerCase());
  }

  return { hosts: [...hosts], keccaks: [...keccaks] };
}

function replaceKnownTokens(text, pin, known) {
  let out = text;
  for (const oldHost of known.hosts) {
    if (oldHost !== pin.host) {
      out = out.replaceAll(oldHost, pin.host);
    }
    const oldLow = oldHost.toLowerCase();
    const newLow = pin.host.toLowerCase();
    if (oldLow !== newLow) {
      out = out.replaceAll(oldLow, newLow);
    }
  }
  for (const oldKeccak of known.keccaks) {
    if (oldKeccak !== pin.keccak) {
      out = out.replace(new RegExp(oldKeccak, 'gi'), pin.keccak);
    }
  }
  return out;
}

function formatCommas(n) {
  return Number(n).toLocaleString('en-US');
}

function updateProseFile(relPath, text, pin, known) {
  let out = replaceKnownTokens(text, pin, known);
  const fmtBytes = formatCommas(pin.bytes);

  out = out
    .replace(/\*\*\d+\*\* EIP-170 chunks/g, `**${pin.chunks}** EIP-170 chunks`)
    .replace(/\*\*\d+\*\* B/g, `**${pin.bytes}** B`);

  if (relPath === 'README.md') {
    out = out
      .replace(
        /keccak256\(utf8\(onchain-ui\/dist\/index\.html\)\) = 0x[0-9a-fA-F]{64}/g,
        `keccak256(utf8(onchain-ui/dist/index.html)) = ${pin.keccak}`,
      );
  } else if (relPath === 'docs/protected-account/delivery-register.md') {
    out = out
      .replace(
        /`onchain-ui\/dist\/index\.html` = `[\d,]+ B`, \*\*\d+ chunks\*\*/g,
        `\`onchain-ui/dist/index.html\` = \`${fmtBytes} B\`, **${pin.chunks} chunks**`,
      )
      .replace(/`PAGE_KECCAK` `0x[0-9a-fA-F]{64}`/g, `\`PAGE_KECCAK\` \`${pin.keccak}\``)
      .replace(/`VERSION_HOST` `0x[0-9a-fA-F]{40}`/g, `\`VERSION_HOST\` \`${pin.host}\``)
      .replace(
        /freeze `\d+\/16` chunks \(`[\d,]+ B`/g,
        `freeze \`${pin.chunks}/16\` chunks (\`${fmtBytes} B\``,
      );
  } else if (relPath === '.cursor/skills/verify-blacksmith/features/pin.md') {
    out = out
      .replace(/html\(\)` keccak equals `0x[0-9a-fA-F]{64}`/g, `html()\` keccak equals \`${pin.keccak}\``)
      .replace(/`#hostAddr` is `0x[0-9a-fA-F]{40}`/g, `\`#hostAddr\` is \`${pin.host.toLowerCase()}\``);
  }

  return out;
}

const PROSE_TARGETS = [
  'README.md',
  'AGENTS.md',
  'docs/protected-account/delivery-register.md',
  '.cursor/skills/verify-blacksmith/SKILL.md',
  '.cursor/skills/verify-blacksmith/features/README.md',
  '.cursor/skills/verify-blacksmith/features/pin.md',
];

export function syncPins({ repoRoot = defaultRoot, check = false, build = false } = {}) {
  if (build || !existsSync(join(repoRoot, 'onchain-ui/dist/index.html'))) {
    const res = spawnSync(process.execPath, [join(repoRoot, 'onchain-ui/build.mjs')], {
      cwd: repoRoot,
      stdio: 'inherit',
    });
    if (res.status !== 0) {
      throw new Error('onchain-ui/build.mjs failed');
    }
  }

  const pin = computeDistPin(repoRoot);
  const known = collectKnownOldPins(repoRoot);
  const changed = [];

  const apply = (relPath, nextContent) => {
    const abs = join(repoRoot, relPath);
    const prev = existsSync(abs) ? readFileSync(abs, 'utf8') : '';
    if (prev !== nextContent) {
      changed.push(relPath);
      if (!check) {
        writeFileSync(abs, nextContent);
      }
    }
  };

  // 1. onchain-ui/host-pin.mjs
  apply('onchain-ui/host-pin.mjs', renderHostPin(pin));

  // 2. onchain-ui/contracts/script/Deploy.s.sol
  const deployRel = 'onchain-ui/contracts/script/Deploy.s.sol';
  const deployPrev = readFileSync(join(repoRoot, deployRel), 'utf8');
  const deployNext = deployPrev
    .replace(/PUBLISHED_HOST = 0x[0-9a-fA-F]{40}/, `PUBLISHED_HOST = ${pin.host}`)
    .replace(/PUBLISHED_KECCAK = 0x[0-9a-fA-F]{64}/, `PUBLISHED_KECCAK = ${pin.keccak}`);
  apply(deployRel, deployNext);

  // 3..8. Prose & skill references
  for (const rel of PROSE_TARGETS) {
    const prev = readFileSync(join(repoRoot, rel), 'utf8');
    const next = updateProseFile(rel, prev, pin, known);
    apply(rel, next);
  }

  return { pin, changed };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isMain) {
  const check = process.argv.includes('--check');
  const build = process.argv.includes('--build');
  const { pin, changed } = syncPins({ repoRoot: defaultRoot, check, build });
  if (check) {
    if (changed.length > 0) {
      console.error('freeze pins out of sync in:', changed.join(', '));
      console.error('run: node onchain-ui/dev/sync-pins.mjs');
      process.exit(1);
    }
    console.log('pins in sync:', pin.bytes, 'B', pin.chunks, 'chunks', pin.keccak, pin.host);
  } else if (changed.length > 0) {
    console.log('synced pins in', changed.length, 'file(s):', changed.join(', '));
    console.log('freeze:', pin.bytes, 'B', pin.chunks, 'chunks', pin.keccak, pin.host);
  } else {
    console.log('pins already in sync:', pin.bytes, 'B', pin.chunks, 'chunks', pin.keccak, pin.host);
  }
}
