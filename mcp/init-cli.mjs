#!/usr/bin/env node
/**
 * Blacksmith Wallet onboarding wizard (`blacksmith-init`).
 * Supports non-interactive flags and guided TTY setup for data directory,
 * curated Policy Engine v2 templates, owner/relayer keystores, optional signerd
 * config, and ready-to-paste Cursor / Claude Desktop MCP config snippets.
 * Zero npm dependencies.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isAddress } from '../onchain-ui/kernel.mjs';
import { randomPrivateKeyBytes } from './eth-crypto.mjs';
import { writeKeystore, writeRelayerKeystore } from './keystore.mjs';
import { blacksmithHome, signPolicyFile } from './policy.mjs';
import { resolveProfile } from './profiles.mjs';
import { normalizeNamespace } from './namespace.mjs';
import { listTemplates, loadTemplate, TEMPLATE_NAMES } from './templates.mjs';

const USAGE = `Usage: blacksmith-init [options]

Guided or non-interactive onboarding for @blacksmith-wallet/mcp.

Options:
  --home <dir>            Data directory (default: BLACKSMITH_HOME or ~/.blacksmith)
  --template <id>         Policy template: ${TEMPLATE_NAMES.join(' | ')} (default: read-only-observer)
  --recipients <list>     Comma-separated 0x allowlist recipient addresses
  --namespace <id>        Optional multi-agent namespace (e.g. trader-agent)
  --profile <name>        MCP capability profile: read-only | drafter | session-agent | operator
  --pass-file <path>      Mode-0600 passphrase file for keystore generation / policy signing
  --generate-owner        Generate an encrypted V3 owner keystore (scrypt N=262144, mode 0600)
  --generate-relayer      Generate a dedicated gas-relayer keystore (mode 0600)
  --sign-policy           Sign policy.json -> policy.json.sig with the owner keystore
  --signerd               Write signerd.json config and wire --signerd in MCP snippets
  --rpc <url>             Optional custom RPC URL to include in client config notes
  --client <target>       Config snippet target: cursor | claude | all (default: all)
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

export function buildMcpConfigs({ homeDir, profile, namespace = '', useSignerd = false, passFile = '', rpc = '' }) {
  const args = ['-y', '@blacksmith-wallet/mcp', '--profile', profile];
  if (namespace) args.push('--namespace', namespace);
  const sockPath = join(homeDir, 'signerd.sock');
  if (useSignerd) args.push('--signerd', sockPath);

  const env = { BLACKSMITH_HOME: homeDir };
  if (namespace) env.BLACKSMITH_NAMESPACE = namespace;
  if (passFile && !useSignerd) env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  if (rpc) env.BLACKSMITH_RPC_URL = rpc;

  const entry = {
    command: 'npx',
    args,
    env,
  };

  return {
    cursor: {
      path: '~/.cursor/mcp.json',
      config: {
        mcpServers: {
          blacksmith: entry,
        },
      },
    },
    claudeDesktop: {
      path: '~/Library/Application Support/Claude/claude_desktop_config.json',
      config: {
        mcpServers: {
          blacksmith: entry,
        },
      },
    },
  };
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
  const client = String(flags.client || 'all').trim().toLowerCase();
  if (client !== 'cursor' && client !== 'claude' && client !== 'all') {
    throw new Error(`Invalid --client "${client}". Use cursor, claude, or all.`);
  }

  if (interactive && !templateId) {
    const rl = createInterface({ input: stdin, output: process.stdout });
    try {
      const hAns = (await rl.question(`Data directory [${homeDir}]: `)).trim();
      if (hAns) homeDir = resolve(hAns.replace(/^~(?=\/|$)/, homedir()));

      stdout('\nAvailable policy templates:\n');
      for (const t of listTemplates()) {
        stdout(`  - ${t.id}: ${t.description}\n`);
      }
      const tAns = (await rl.question('Policy template [read-only-observer]: ')).trim();
      templateId = tAns || 'read-only-observer';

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

  if (!templateId) templateId = 'read-only-observer';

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

  const mcpConfigs = buildMcpConfigs({
    homeDir,
    profile,
    namespace,
    useSignerd,
    passFile,
    rpc: flags.rpc ? String(flags.rpc).trim() : '',
  });

  const summary = {
    homeDir,
    template: loaded.id,
    profile,
    ...(namespace ? { namespace } : {}),
    policyFile,
    policyVersion: loaded.parsed.version,
    owner: owner ? { path: owner.path, address: owner.address } : null,
    relayer: relayer ? { path: relayer.path, address: relayer.address } : null,
    policySignature: policySig ? { path: policySig.sigPath, signer: policySig.signer, hash: policySig.hash } : null,
    signerdConfig: signerdConfigPath || null,
    createdFiles,
    mcpConfigs:
      client === 'cursor'
        ? { cursor: mcpConfigs.cursor }
        : client === 'claude'
          ? { claudeDesktop: mcpConfigs.claudeDesktop }
          : mcpConfigs,
  };

  if (flags.json) {
    stdout(JSON.stringify(summary, null, 2) + '\n');
  } else {
    stdout(`Blacksmith Wallet initialized in ${homeDir}\n`);
    stdout(`  template: ${loaded.id} (Policy Engine v${loaded.parsed.version})\n`);
    stdout(`  profile:  ${profile}\n`);
    if (namespace) stdout(`  namespace: ${namespace}\n`);
    stdout(`  policy:   ${policyFile}\n`);
    if (owner) stdout(`  owner:    ${owner.address} (${owner.path})\n`);
    if (relayer) stdout(`  relayer:  ${relayer.address} (${relayer.path})\n`);
    if (policySig) stdout(`  policy.sig: ${policySig.sigPath} (signer ${policySig.signer})\n`);
    if (signerdConfigPath) stdout(`  signerd:  ${signerdConfigPath}\n`);
    if (client === 'cursor' || client === 'all') {
      stdout(`\nCursor MCP config (${mcpConfigs.cursor.path}):\n`);
      stdout(JSON.stringify(mcpConfigs.cursor.config, null, 2) + '\n');
    }
    if (client === 'claude' || client === 'all') {
      stdout(`\nClaude Desktop MCP config (${mcpConfigs.claudeDesktop.path}):\n`);
      stdout(JSON.stringify(mcpConfigs.claudeDesktop.config, null, 2) + '\n');
    }
    stdout('\nNext: run `blacksmith-doctor` to verify permissions, signer backend, and policy integrity.\n');
  }

  return { exitCode: 0, summary };
}

const isMain = process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);
if (isMain) {
  runInit(process.argv.slice(2))
    .then((r) => process.exit(r.exitCode))
    .catch((e) => {
      process.stderr.write(((e && e.message) || String(e)) + '\n');
      process.exit(1);
    });
}
