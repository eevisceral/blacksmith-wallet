#!/usr/bin/env node
/**
 * Unified `@blacksmith-wallet/mcp` CLI & MCP server entrypoint.
 *
 * Subcommands:
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp init [opts]       Zero-friction onboarding & Base Sepolia $1 walkthrough
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp companion [opts]  Localhost-only status & WYSIWYS approval HTTP server
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp attest [opts]     Generate or verify Safety Attestation Bundles
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp doctor [opts]     Verify permissions, signer backend & integrity
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp signerd [opts]    Start privilege-separated signer daemon (Unix / vsock)
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp approve [opts]    HITL WYSIWYS approval CLI
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp panic [opts]      Emergency kill switch CLI
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp keystore [opts]   Encrypted V3 keystore management CLI
 *   npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp [mcp-flags]       Run stdio MCP server (default)
 */
import { isEntrypoint } from '../entrypoint.mjs';
import { spawn } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInit } from '../init-cli.mjs';
import { runDoctorCli } from '../doctor-cli.mjs';
import { runCompanionCli } from '../companion-server.mjs';
import { runAttestationCli } from '../attestation.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const MCP_DIR = resolve(HERE, '..');

const SPAWN_SUBCOMMANDS = Object.freeze({
  server: join(MCP_DIR, 'server.mjs'),
  mcp: join(MCP_DIR, 'server.mjs'),
  signerd: join(MCP_DIR, 'daemon', 'signerd.mjs'),
  approve: join(MCP_DIR, 'approve-cli.mjs'),
  panic: join(MCP_DIR, 'panic-cli.mjs'),
  keystore: join(MCP_DIR, 'keystore-cli.mjs'),
});

const SUBCOMMANDS = new Set([
  'init',
  'doctor',
  'companion',
  'attest',
  ...Object.keys(SPAWN_SUBCOMMANDS),
]);

function spawnScript(scriptPath, args) {
  return new Promise((resolveExit, rejectExit) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      stdio: 'inherit',
      env: process.env,
    });
    child.on('error', rejectExit);
    child.on('exit', (code, signal) => {
      if (signal) resolveExit(1);
      else resolveExit(code == null ? 0 : code);
    });
  });
}

export async function runBlacksmithCli(argv, io = {}) {
  const args = Array.isArray(argv) ? argv : [];
  const first = args[0] && !args[0].startsWith('-') ? String(args[0]).trim().toLowerCase() : '';

  if (first === 'init') {
    return runInit(args.slice(1), io);
  }
  if (first === 'doctor') {
    return runDoctorCli(args.slice(1), io);
  }
  if (first === 'companion') {
    return runCompanionCli(args.slice(1), io);
  }
  if (first === 'attest') {
    return runAttestationCli(args.slice(1), io);
  }
  if (first && Object.prototype.hasOwnProperty.call(SPAWN_SUBCOMMANDS, first)) {
    const exitCode = await spawnScript(SPAWN_SUBCOMMANDS[first], args.slice(1));
    return { exitCode };
  }
  if (first && !SUBCOMMANDS.has(first)) {
    throw new Error(
      `Unknown subcommand "${args[0]}". Expected one of: init, companion, attest, doctor, signerd, approve, panic, keystore (or omit to start stdio MCP server).`,
    );
  }

  const exitCode = await spawnScript(SPAWN_SUBCOMMANDS.server, args);
  return { exitCode };
}

if (isEntrypoint(import.meta)) {
  runBlacksmithCli(process.argv.slice(2))
    .then((r) => {
      if (r && r.instance) {
        const stop = () => r.instance.close().finally(() => process.exit(0));
        process.on('SIGINT', stop);
        process.on('SIGTERM', stop);
        return;
      }
      process.exit(r && typeof r.exitCode === 'number' ? r.exitCode : 0);
    })
    .catch((e) => {
      process.stderr.write(((e && e.message) || String(e)) + '\n');
      process.exit(1);
    });
}
