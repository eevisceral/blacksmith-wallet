#!/usr/bin/env node
/**
 * Blacksmith Wallet onboarding wizard (`blacksmith-init`).
 * Supports non-interactive flags and guided TTY setup for data directory,
 * curated Policy Engine v2 templates, owner/relayer keystores, optional signerd
 * config, and ready-to-paste Cursor / Claude Desktop MCP config snippets.
 * Zero npm dependencies.
 */
import { isEntrypoint } from './entrypoint.mjs';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ENTRY_POINT, PLACEHOLDER_ECDSA, encodeExecute, hashUserOp, isAddress } from '../onchain-ui/kernel.mjs';
import { randomPrivateKeyBytes } from './eth-crypto.mjs';
import { writeKeystore, writeRelayerKeystore } from './keystore.mjs';
import { blacksmithHome, signPolicyFile } from './policy.mjs';
import { resolveProfile } from './profiles.mjs';
import { normalizeNamespace } from './namespace.mjs';
import { listTemplates, loadTemplate, TEMPLATE_NAMES } from './templates.mjs';
import { buildWysiwysSummary } from './wysiwys.mjs';

export const BASE_SEPOLIA_CHAIN_ID = 84532;
export const BASE_SEPOLIA_PRESET = Object.freeze({
  chainId: BASE_SEPOLIA_CHAIN_ID,
  slug: 'base-sepolia',
  name: 'Base Sepolia',
  rpcs: Object.freeze(['https://sepolia.base.org', 'https://base-sepolia-rpc.publicnode.com']),
  explorer: 'https://sepolia.basescan.org/tx/',
  faucet: 'https://portal.cdp.coinbase.com/products/faucet',
  entryPoint: ENTRY_POINT,
  usdCapCents: 100,
  nativeCapWei: '400000000000000',
  sampleTransferWei: '100000000000000',
  ethPriceUsdCents: 250000,
});

export const IDE_TARGETS = Object.freeze(['cursor', 'claude-desktop', 'claude-code', 'windsurf', 'vscode']);

const CHAIN_ALIASES = Object.freeze({
  '1': 1,
  ethereum: 1,
  eth: 1,
  mainnet: 1,
  '8453': 8453,
  base: 8453,
  '84532': BASE_SEPOLIA_CHAIN_ID,
  'base-sepolia': BASE_SEPOLIA_CHAIN_ID,
  base_sepolia: BASE_SEPOLIA_CHAIN_ID,
  basesepolia: BASE_SEPOLIA_CHAIN_ID,
  '42161': 42161,
  arbitrum: 42161,
  arb: 42161,
  '10': 10,
  optimism: 10,
  op: 10,
  '137': 137,
  polygon: 137,
  matic: 137,
  pol: 137,
});

const USAGE = `Usage: blacksmith-init [options]
       npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp init [options]

Guided or non-interactive onboarding for @blacksmith-wallet/mcp.

Options:
  --home <dir>            Data directory (default: BLACKSMITH_HOME or ~/.blacksmith)
  --chain <name|id>       Target chain preset: base-sepolia (84532, $1 guided walkthrough) | ethereum | base | arbitrum | optimism | polygon
  --template <id>         Policy template: ${TEMPLATE_NAMES.join(' | ')} (default: read-only-observer, or treasury-dca on base-sepolia)
  --recipients <list>     Comma-separated 0x allowlist recipient addresses
  --namespace <id>        Optional multi-agent namespace (e.g. trader-agent)
  --profile <name>        MCP capability profile: read-only | drafter | session-agent | operator
  --pass-file <path>      Mode-0600 passphrase file for keystore generation / policy signing
  --generate-owner        Generate an encrypted V3 owner keystore (scrypt N=262144, mode 0600)
  --generate-relayer      Generate a dedicated gas-relayer keystore (mode 0600)
  --sign-policy           Sign policy.json -> policy.json.sig with the owner keystore
  --signerd               Write signerd.json config and wire --signerd in MCP snippets
  --rpc <url>             Optional custom RPC URL to include in client config notes
  --ide <target>          IDE config snippet target: cursor | claude-desktop | claude-code | windsurf | vscode | all (default: all)
  --client <target>       Alias for --ide (also accepts legacy "claude")
  --force                 Overwrite existing policy.json / signerd.json
  --list-templates        List curated Policy Engine v2 templates and exit
  --non-interactive       Skip TTY prompts and use flags/defaults
  --json                  Output structured JSON summary
  -h, --help              Show this help
`;

export function parseInitArgs(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      flags.help = true;
    } else if (
      a === '--generate-owner' ||
      a === '--generate-relayer' ||
      a === '--sign-policy' ||
      a === '--signerd' ||
      a === '--force' ||
      a === '--list-templates' ||
      a === '--non-interactive' ||
      a === '--json'
    ) {
      flags[a.slice(2)] = true;
    } else if (a.startsWith('--') && a.includes('=')) {
      const idx = a.indexOf('=');
      flags[a.slice(2, idx)] = a.slice(idx + 1);
    } else if (a.startsWith('--') && i + 1 < argv.length) {
      flags[a.slice(2)] = argv[++i];
    } else {
      pos.push(a);
    }
  }
  return { flags, pos };
}

function readPassFileStrict(passFile) {
  if (!passFile) throw new Error('Keystore generation or policy signing requires --pass-file (mode 0600) or BLACKSMITH_KEYSTORE_PASS_FILE.');
  if (!existsSync(passFile)) throw new Error(`Passphrase file does not exist: ${passFile}`);
  if ((statSync(passFile).mode & 0o077) !== 0) {
    throw new Error(`Passphrase file ${passFile} must be mode 0600.`);
  }
  const pw = readFileSync(passFile, 'utf8').replace(/\r?\n$/, '');
  if (!pw) throw new Error(`Passphrase file ${passFile} is empty.`);
  return pw;
}

export function normalizeInitChain(raw) {
  if (raw == null || raw === '') return null;
  const k = String(raw).trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(CHAIN_ALIASES, k)) {
    return CHAIN_ALIASES[k];
  }
  throw new Error(
    `Invalid --chain "${raw}". Use base-sepolia (84532), ethereum (1), base (8453), arbitrum (42161), optimism (10), or polygon (137).`,
  );
}

export function normalizeIdeTarget(raw) {
  const k = String(raw || 'all').trim().toLowerCase();
  if (k === 'all') return 'all';
  if (k === 'cursor') return 'cursor';
  if (k === 'claude' || k === 'claude-desktop' || k === 'claudedesktop') return 'claude-desktop';
  if (k === 'claude-code' || k === 'claudecode') return 'claude-code';
  if (k === 'windsurf') return 'windsurf';
  if (k === 'vscode' || k === 'vs-code') return 'vscode';
  throw new Error(
    `Invalid --ide "${raw}". Use cursor, claude-desktop, claude-code, windsurf, vscode, or all.`,
  );
}

/**
 * Build a deterministic Base Sepolia (84532) $1-equivalent guided first UserOp
 * dry-run walkthrough with canonical WYSIWYS intent summary.
 */
export function buildBaseSepoliaWalkthrough({
  homeDir = '',
  senderAddress = '0x1111111111111111111111111111111111111111',
  recipientAddress = '',
  rpcUrl = '',
} = {}) {
  const sender = isAddress(senderAddress) ? senderAddress.toLowerCase() : '0x1111111111111111111111111111111111111111';
  const recipient = isAddress(recipientAddress) ? recipientAddress.toLowerCase() : sender;
  const effectiveRpc = rpcUrl || BASE_SEPOLIA_PRESET.rpcs[0];
  const sampleValue = BigInt(BASE_SEPOLIA_PRESET.sampleTransferWei);

  const userOp = {
    sender,
    nonce: 0n,
    initCode: '0x',
    callData: encodeExecute(recipient, sampleValue, '0x'),
    callGasLimit: 120_000n,
    verificationGasLimit: 250_000n,
    preVerificationGas: 60_000n,
    maxFeePerGas: 1_500_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: PLACEHOLDER_ECDSA,
  };
  const userOpHash = hashUserOp(userOp, BASE_SEPOLIA_CHAIN_ID);
  const wysiwys = buildWysiwysSummary({
    userOp,
    chainId: BASE_SEPOLIA_CHAIN_ID,
    userOpHash,
  });

  const serializedUserOp = {
    sender: userOp.sender,
    nonce: '0x' + userOp.nonce.toString(16),
    initCode: userOp.initCode,
    callData: userOp.callData,
    callGasLimit: '0x' + userOp.callGasLimit.toString(16),
    verificationGasLimit: '0x' + userOp.verificationGasLimit.toString(16),
    preVerificationGas: '0x' + userOp.preVerificationGas.toString(16),
    maxFeePerGas: '0x' + userOp.maxFeePerGas.toString(16),
    maxPriorityFeePerGas: '0x' + userOp.maxPriorityFeePerGas.toString(16),
    paymasterAndData: userOp.paymasterAndData,
    signature: userOp.signature,
  };

  return {
    chainId: BASE_SEPOLIA_CHAIN_ID,
    chainName: BASE_SEPOLIA_PRESET.name,
    rpcUrl: effectiveRpc,
    explorer: BASE_SEPOLIA_PRESET.explorer,
    faucetUrl: BASE_SEPOLIA_PRESET.faucet,
    entryPoint: BASE_SEPOLIA_PRESET.entryPoint,
    budgetCapUsd: '$1.00',
    budgetCapWei: BASE_SEPOLIA_PRESET.nativeCapWei,
    sampleTransferWei: BASE_SEPOLIA_PRESET.sampleTransferWei,
    userOp: serializedUserOp,
    userOpHash,
    wysiwys: {
      summaryHash: wysiwys.summaryHash,
      summaryLines: wysiwys.summaryLines,
      summaryText: wysiwys.summaryText,
    },
    steps: [
      `1. Fund your Base Sepolia EOA / Kernel with testnet ETH from ${BASE_SEPOLIA_PRESET.faucet} (~0.001 ETH is plenty).`,
      `2. Verify local setup: BLACKSMITH_HOME=${homeDir || '~/.blacksmith'} npx --package=@blacksmith-wallet/mcp@latest blacksmith-mcp doctor`,
      `3. Inspect the $1-capped Policy Engine v2 file and review the WYSIWYS summaryHash (${wysiwys.summaryHash}).`,
      '4. Run a dry-run submit_userop (live: false) via your IDE MCP client to simulate EntryPoint.handleOps before broadcasting.',
      '5. Once dry-run passes, run submit_userop with live: true (or start the local companion server for HITL WYSIWYS approval).',
    ],
  };
}

export function buildMcpConfigs({ homeDir, profile, namespace = '', useSignerd = false, passFile = '', rpc = '', chain = null }) {
  const args = ['-y', '@blacksmith-wallet/mcp', '--profile', profile];
  if (namespace) args.push('--namespace', namespace);
  const sockPath = join(homeDir, 'signerd.sock');
  if (useSignerd) args.push('--signerd', sockPath);

  const env = { BLACKSMITH_HOME: homeDir };
  if (namespace) env.BLACKSMITH_NAMESPACE = namespace;
  if (passFile && !useSignerd) env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  if (rpc) env.BLACKSMITH_RPC_URL = rpc;
  if (chain != null) env.BLACKSMITH_CHAIN_ID = String(chain);

  const entry = {
    command: 'npx',
    args,
    env,
  };

  const claudeCodeArgs = ['mcp', 'add', 'blacksmith'];
  for (const [k, v] of Object.entries(env)) {
    claudeCodeArgs.push('-e', `${k}=${v}`);
  }
  claudeCodeArgs.push('--', 'npx', ...args);

  return {
    cursor: {
      ide: 'cursor',
      label: 'Cursor',
      path: '~/.cursor/mcp.json',
      config: {
        mcpServers: {
          blacksmith: entry,
        },
      },
    },
    claudeDesktop: {
      ide: 'claude-desktop',
      label: 'Claude Desktop',
      path: '~/Library/Application Support/Claude/claude_desktop_config.json',
      config: {
        mcpServers: {
          blacksmith: entry,
        },
      },
    },
    claudeCode: {
      ide: 'claude-code',
      label: 'Claude Code',
      path: '.mcp.json',
      cliCommand: `claude ${claudeCodeArgs.join(' ')}`,
      config: {
        mcpServers: {
          blacksmith: entry,
        },
      },
    },
    windsurf: {
      ide: 'windsurf',
      label: 'Windsurf',
      path: '~/.codeium/windsurf/mcp_config.json',
      config: {
        mcpServers: {
          blacksmith: entry,
        },
      },
    },
    vscode: {
      ide: 'vscode',
      label: 'VS Code',
      path: '.vscode/mcp.json',
      config: {
        servers: {
          blacksmith: {
            type: 'stdio',
            ...entry,
          },
        },
      },
    },
  };
}

function selectMcpConfigs(allConfigs, ideTarget) {
  switch (ideTarget) {
    case 'cursor':
      return { cursor: allConfigs.cursor };
    case 'claude-desktop':
      return { claudeDesktop: allConfigs.claudeDesktop };
    case 'claude-code':
      return { claudeCode: allConfigs.claudeCode };
    case 'windsurf':
      return { windsurf: allConfigs.windsurf };
    case 'vscode':
      return { vscode: allConfigs.vscode };
    case 'all':
    default:
      return allConfigs;
  }
}

export async function runInit(argv, io = {}) {
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const stdin = io.stdin || process.stdin;
  const interactive =
    io.interactive !== undefined
      ? Boolean(io.interactive)
      : Boolean(stdin && stdin.isTTY && !argv.includes('--non-interactive') && !argv.includes('--json'));

  const { flags } = parseInitArgs(argv);
  if (flags.help) {
    stdout(USAGE);
    return { exitCode: 0, help: true };
  }

  if (flags['list-templates']) {
    const items = listTemplates();
    if (flags.json) {
      stdout(JSON.stringify(items, null, 2) + '\n');
    } else {
      for (const t of items) {
        stdout(`${t.id.padEnd(20)} (${t.recommendedProfile})  ${t.description}\n`);
      }
    }
    return { exitCode: 0, templates: items };
  }

  let homeDir = flags.home ? resolve(flags.home) : blacksmithHome();
  let templateId = flags.template ? String(flags.template).trim().toLowerCase() : '';
  let recipientsRaw = flags.recipients ? String(flags.recipients) : '';
  let namespace = flags.namespace ? normalizeNamespace(flags.namespace) : '';
  let useSignerd = Boolean(flags.signerd);
  let generateOwner = Boolean(flags['generate-owner']);
  let generateRelayer = Boolean(flags['generate-relayer']);
  let signPolicy = Boolean(flags['sign-policy']);
  const passFile = String(flags['pass-file'] || process.env.BLACKSMITH_KEYSTORE_PASS_FILE || '').trim();
  const chainId = normalizeInitChain(flags.chain);
  const ideTarget = normalizeIdeTarget(flags.ide || flags.client || 'all');

  if (interactive && !templateId) {
    const rl = createInterface({ input: stdin, output: process.stdout });
    try {
      const hAns = (await rl.question(`Data directory [${homeDir}]: `)).trim();
      if (hAns) homeDir = resolve(hAns.replace(/^~(?=\/|$)/, homedir()));

      stdout('\nAvailable policy templates:\n');
      for (const t of listTemplates()) {
        stdout(`  - ${t.id}: ${t.description}\n`);
      }
      const defaultTpl = chainId === BASE_SEPOLIA_CHAIN_ID ? 'treasury-dca' : 'read-only-observer';
      const tAns = (await rl.question(`Policy template [${defaultTpl}]: `)).trim();
      templateId = tAns || defaultTpl;

      const rAns = (await rl.question('Allowlist recipients (comma-separated 0x addresses, optional): ')).trim();
      if (rAns) recipientsRaw = rAns;

      const nsAns = (await rl.question('Agent namespace (optional, e.g. trader-agent): ')).trim();
      if (nsAns) namespace = normalizeNamespace(nsAns);

      const sdAns = (await rl.question('Configure privilege-separated signerd daemon? [y/N]: ')).trim().toLowerCase();
      if (sdAns === 'y' || sdAns === 'yes') useSignerd = true;
    } finally {
      rl.close();
    }
  }

  if (!templateId) {
    templateId = chainId === BASE_SEPOLIA_CHAIN_ID ? 'treasury-dca' : 'read-only-observer';
  }

  const recipients = recipientsRaw
    ? recipientsRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
  for (const r of recipients) {
    if (!isAddress(r)) throw new Error(`Invalid recipient address "${r}".`);
  }

  const catalogEntry = listTemplates().find((t) => t.id === templateId);
  const profile = resolveProfile(flags.profile || (catalogEntry ? catalogEntry.recommendedProfile : 'session-agent'));

  mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  if (homeDir !== homedir()) {
    try {
      chmodSync(homeDir, 0o700);
    } catch {
    }
  }

  const overrides = {};
  if (recipients.length) overrides.allow_recipients = recipients.map((r) => r.toLowerCase());
  if (signPolicy) overrides.require_signed_policy = true;

  if (chainId === BASE_SEPOLIA_CHAIN_ID && templateId !== 'read-only-observer') {
    overrides.max_native_wei = BASE_SEPOLIA_PRESET.nativeCapWei;
    overrides.require_dry_run_first = true;
    overrides.windows = {
      '24h': {
        max_native_wei: BASE_SEPOLIA_PRESET.nativeCapWei,
      },
    };
    overrides.global_budget = {
      enabled: true,
      max_usd_cents_per_op: BASE_SEPOLIA_PRESET.usdCapCents,
      windows: {
        '24h': {
          max_usd_cents: BASE_SEPOLIA_PRESET.usdCapCents,
          max_eth_wei: BASE_SEPOLIA_PRESET.nativeCapWei,
        },
      },
      prices_usd_cents: {
        eth: BASE_SEPOLIA_PRESET.ethPriceUsdCents,
        native: BASE_SEPOLIA_PRESET.ethPriceUsdCents,
      },
    };
  }

  const baseLoaded = loadTemplate(templateId, overrides);
  if (namespace) {
    overrides.namespaces = {
      [namespace]: {
        label: namespace,
        max_native_wei: String(baseLoaded.raw.max_native_wei ?? '0'),
        ...(recipients.length ? { allow_recipients: recipients.map((r) => r.toLowerCase()) } : {}),
      },
    };
  }
  const loaded = loadTemplate(templateId, overrides);

  const policyFile = join(homeDir, 'policy.json');
  const createdFiles = [];
  if (!existsSync(policyFile) || flags.force) {
    writeFileSync(policyFile, JSON.stringify(loaded.raw, null, 2) + '\n', { mode: 0o600 });
    chmodSync(policyFile, 0o600);
    createdFiles.push(policyFile);
  }

  let owner = null;
  let relayer = null;
  let policySig = null;

  if (generateOwner || generateRelayer || signPolicy) {
    const pass = readPassFileStrict(passFile);
    if (generateOwner) {
      const ksPath = join(homeDir, 'keystore.json');
      if (existsSync(ksPath) && !flags.force) {
        throw new Error(`Owner keystore already exists at ${ksPath}. Pass --force to overwrite.`);
      }
      const raw = randomPrivateKeyBytes();
      try {
        owner = writeKeystore(raw, pass, ksPath);
      } finally {
        raw.fill(0);
      }
      createdFiles.push(owner.path);
    }
    if (generateRelayer) {
      const relPath = join(homeDir, 'relayer.keystore.json');
      if (existsSync(relPath) && !flags.force) {
        throw new Error(`Relayer keystore already exists at ${relPath}. Pass --force to overwrite.`);
      }
      const raw = randomPrivateKeyBytes();
      try {
        relayer = writeRelayerKeystore(raw, pass, relPath);
      } finally {
        raw.fill(0);
      }
      createdFiles.push(relayer.path);
    }
    if (signPolicy) {
      const ksPath = join(homeDir, 'keystore.json');
      if (!existsSync(ksPath)) {
        throw new Error(`--sign-policy requires an owner keystore at ${ksPath} (pass --generate-owner or import one first).`);
      }
      policySig = signPolicyFile({
        policyFile,
        keystoreFile: ksPath,
        passwordFile: passFile,
      });
      createdFiles.push(policySig.sigPath);
    }
  }

  let signerdConfigPath = '';
  if (useSignerd) {
    signerdConfigPath = join(homeDir, 'signerd.json');
    const signerdCfg = {
      socketPath: join(homeDir, 'signerd.sock'),
      sockMode: '0600',
      requireSignedPolicy: Boolean(signPolicy || loaded.raw.require_signed_policy),
      ...(owner ? { expectedOwner: owner.address.toLowerCase() } : {}),
    };
    if (!existsSync(signerdConfigPath) || flags.force) {
      mkdirSync(dirname(signerdConfigPath), { recursive: true });
      writeFileSync(signerdConfigPath, JSON.stringify(signerdCfg, null, 2) + '\n', { mode: 0o600 });
      chmodSync(signerdConfigPath, 0o600);
      createdFiles.push(signerdConfigPath);
    }
  }

  const effectiveRpc = flags.rpc
    ? String(flags.rpc).trim()
    : chainId === BASE_SEPOLIA_CHAIN_ID
      ? BASE_SEPOLIA_PRESET.rpcs[0]
      : '';

  let walkthrough = null;
  let walkthroughPath = '';
  if (chainId === BASE_SEPOLIA_CHAIN_ID) {
    walkthrough = buildBaseSepoliaWalkthrough({
      homeDir,
      senderAddress: owner ? owner.address : undefined,
      recipientAddress: recipients[0] || (owner ? owner.address : ''),
      rpcUrl: effectiveRpc,
    });
    walkthroughPath = join(homeDir, 'base-sepolia-walkthrough.json');
    if (!existsSync(walkthroughPath) || flags.force) {
      writeFileSync(walkthroughPath, JSON.stringify(walkthrough, null, 2) + '\n', { mode: 0o600 });
      chmodSync(walkthroughPath, 0o600);
      createdFiles.push(walkthroughPath);
    }
  }

  const mcpConfigs = buildMcpConfigs({
    homeDir,
    profile,
    namespace,
    useSignerd,
    passFile,
    rpc: effectiveRpc,
    chain: chainId,
  });
  const selectedConfigs = selectMcpConfigs(mcpConfigs, ideTarget);

  const summary = {
    homeDir,
    template: loaded.id,
    profile,
    ...(chainId != null ? { chainId } : {}),
    ...(namespace ? { namespace } : {}),
    policyFile,
    policyVersion: loaded.parsed.version,
    owner: owner ? { path: owner.path, address: owner.address } : null,
    relayer: relayer ? { path: relayer.path, address: relayer.address } : null,
    policySignature: policySig ? { path: policySig.sigPath, signer: policySig.signer, hash: policySig.hash } : null,
    signerdConfig: signerdConfigPath || null,
    ...(walkthrough ? { walkthrough, walkthroughFile: walkthroughPath } : {}),
    createdFiles,
    mcpConfigs: selectedConfigs,
  };

  if (flags.json) {
    stdout(JSON.stringify(summary, null, 2) + '\n');
  } else {
    stdout(`Blacksmith Wallet initialized in ${homeDir}\n`);
    stdout(`  template: ${loaded.id} (Policy Engine v${loaded.parsed.version})\n`);
    stdout(`  profile:  ${profile}\n`);
    if (chainId != null) {
      stdout(`  chain:    ${chainId === BASE_SEPOLIA_CHAIN_ID ? 'Base Sepolia (84532) — $1 guided first UserOp preset' : String(chainId)}\n`);
    }
    if (namespace) stdout(`  namespace: ${namespace}\n`);
    stdout(`  policy:   ${policyFile}\n`);
    if (owner) stdout(`  owner:    ${owner.address} (${owner.path})\n`);
    if (relayer) stdout(`  relayer:  ${relayer.address} (${relayer.path})\n`);
    if (policySig) stdout(`  policy.sig: ${policySig.sigPath} (signer ${policySig.signer})\n`);
    if (signerdConfigPath) stdout(`  signerd:  ${signerdConfigPath}\n`);
    if (walkthrough) {
      stdout(`\nBase Sepolia ($1 guided first UserOp) walkthrough (${walkthroughPath}):\n`);
      stdout(`  userOpHash:  ${walkthrough.userOpHash}\n`);
      stdout(`  summaryHash: ${walkthrough.wysiwys.summaryHash}\n`);
      for (const step of walkthrough.steps) {
        stdout(`  ${step}\n`);
      }
    }
    for (const cfg of Object.values(selectedConfigs)) {
      stdout(`\n${cfg.label} MCP config (${cfg.path}):\n`);
      if (cfg.cliCommand) stdout(`  CLI: ${cfg.cliCommand}\n`);
      stdout(JSON.stringify(cfg.config, null, 2) + '\n');
    }
    stdout('\nNext: run `blacksmith-doctor` to verify permissions, signer backend, and policy integrity.\n');
  }

  return { exitCode: 0, summary };
}

if (isEntrypoint(import.meta)) {
  runInit(process.argv.slice(2))
    .then((r) => process.exit(r.exitCode))
    .catch((e) => {
      process.stderr.write(((e && e.message) || String(e)) + '\n');
      process.exit(1);
    });
}
