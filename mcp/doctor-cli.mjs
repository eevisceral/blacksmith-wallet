#!/usr/bin/env node
/**
 * Blacksmith Wallet environment and security diagnostics (`blacksmith-doctor`).
 * Checks Node version, Foundry cast / isolated signer-worker backend, file
 * permissions (0600), policy.json schema + policy.json.sig, breaker.json state,
 * audit.jsonl hash-chain integrity, and optional RPC connectivity.
 * Zero npm dependencies.
 */
import { existsSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { jrpc } from '../onchain-ui/rpc.mjs';
import { alchKey, alchRpc } from '../onchain-ui/alchemy.mjs';
import { signerBackendInfo } from './cast-sign.mjs';
import { blacksmithHome, policySigPath, policyStatus } from './policy.mjs';
import { BREAKER_STATES, getBreakerState } from './monitor.mjs';
import { verifyAuditChain } from './audit.mjs';
import { activeNamespace, namespaceDir } from './namespace.mjs';

const USAGE = `Usage: blacksmith-doctor [options]

Verify local Blacksmith Wallet harness health and security invariants.

Options:
  --home <dir>        Data directory (default: BLACKSMITH_HOME or ~/.blacksmith)
  --rpc <url>         Check RPC connectivity against this JSON-RPC endpoint
  --chain <id>        Expected chainId for RPC check (default: 1)
  --namespace <id>    Also inspect an agent namespace directory
  --offline           Skip live RPC connectivity check
  --json              Output structured JSON report
  -h, --help          Show this help
`;

export function parseDoctorArgs(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      flags.help = true;
    } else if (a === '--json' || a === '--offline') {
      flags[a.slice(2)] = true;
    } else if (a.startsWith('--') && a.includes('=')) {
      const idx = a.indexOf('=');
      flags[a.slice(2, idx)] = a.slice(idx + 1);
    } else if (a.startsWith('--') && i + 1 < argv.length) {
      flags[a.slice(2)] = argv[++i];
    }
  }
  return flags;
}

function checkNodeVersion() {
  const ver = process.versions.node || '0.0.0';
  const major = Number(ver.split('.')[0] || 0);
  if (major >= 20) {
    return { id: 'node_version', status: 'ok', detail: `Node.js v${ver} (>= 20)` };
  }
  return { id: 'node_version', status: 'fail', detail: `Node.js v${ver} is unsupported; Node >= 20 is required.` };
}

function checkSignerBackend() {
  try {
    const info = signerBackendInfo({ fresh: true });
    if (info.active === 'cast' && info.castAvailable) {
      return {
        id: 'signer_backend',
        status: 'ok',
        detail: `Foundry cast available (active: cast; fallback worker ready at ${info.workerPath})`,
        meta: info,
      };
    }
    if (info.configured === 'cast' && !info.castAvailable) {
      return {
        id: 'signer_backend',
        status: 'fail',
        detail: 'BLACKSMITH_SIGNER_BACKEND=cast is forced, but Foundry cast is not on PATH.',
        meta: info,
      };
    }
    if (info.active === 'worker') {
      return {
        id: 'signer_backend',
        status: info.configured === 'worker' ? 'ok' : 'warn',
        detail: info.castAvailable
          ? 'Using isolated Node signer-worker (explicitly configured).'
          : 'Foundry cast not found on PATH; using isolated zero-Foundry Node signer-worker fallback.',
        meta: info,
      };
    }
    return { id: 'signer_backend', status: 'ok', detail: `Active signer backend: ${info.active}`, meta: info };
  } catch (e) {
    return { id: 'signer_backend', status: 'fail', detail: (e && e.message) || String(e) };
  }
}

function checkFileMode(path, label, { secret = false } = {}) {
  if (!existsSync(path)) return null;
  const mode = statSync(path).mode & 0o777;
  const bad = (mode & 0o077) !== 0;
  return {
    path,
    label,
    mode: '0' + mode.toString(8),
    ok: !bad,
    secret,
  };
}

function checkPermissions(homeDir, ns) {
  const checked = [];
  const targets = [
    [join(homeDir, 'keystore.json'), 'owner keystore', true],
    [join(homeDir, 'relayer.keystore.json'), 'relayer keystore', true],
    [join(homeDir, 'sessions.json'), 'sessions', true],
    [join(homeDir, 'policy.json'), 'policy.json', false],
    [join(homeDir, 'policy.json.sig'), 'policy.json.sig', false],
  ];
  if (ns) {
    targets.push([join(namespaceDir(homeDir, ns), 'sessions.json'), `namespace(${ns}) sessions`, true]);
  }
  const passFile = String(process.env.BLACKSMITH_KEYSTORE_PASS_FILE || '').trim();
  if (passFile) targets.push([passFile, 'BLACKSMITH_KEYSTORE_PASS_FILE', true]);
  const relPass = String(process.env.BLACKSMITH_RELAYER_PASS_FILE || '').trim();
  if (relPass) targets.push([relPass, 'BLACKSMITH_RELAYER_PASS_FILE', true]);

  for (const [p, label, secret] of targets) {
    const res = checkFileMode(p, label, { secret });
    if (res) checked.push(res);
  }

  const badSecrets = checked.filter((c) => !c.ok && c.secret);
  const badOther = checked.filter((c) => !c.ok && !c.secret);
  if (badSecrets.length) {
    const names = badSecrets.map((c) => `${c.label} (${c.mode})`).join(', ');
    return {
      id: 'permissions',
      status: 'fail',
      detail: `Insecure permissions on secret files (must be 0600): ${names}`,
      meta: { checked },
    };
  }
  if (badOther.length) {
    const names = badOther.map((c) => `${c.label} (${c.mode})`).join(', ');
    return {
      id: 'permissions',
      status: 'warn',
      detail: `Loose permissions on config files (recommend 0600): ${names}`,
      meta: { checked },
    };
  }
  if (!checked.length) {
    return {
      id: 'permissions',
      status: 'ok',
      detail: `No keystore or policy files found yet in ${homeDir}.`,
      meta: { checked },
    };
  }
  return {
    id: 'permissions',
    status: 'ok',
    detail: `All ${checked.length} checked files are mode 0600.`,
    meta: { checked },
  };
}

function checkPolicy(homeDir, opts = {}) {
  const p = join(homeDir, 'policy.json');
  const sig = policySigPath(p);
  const st = policyStatus({
    policyFile: p,
    sigFile: sig,
    ...(opts.rootDir ? { rootDir: opts.rootDir } : {}),
  });
  if (st.missing) {
    return {
      id: 'policy',
      status: 'warn',
      detail: `No policy.json at ${p}. Run blacksmith-init to create one.`,
      meta: st,
    };
  }
  if (!st.valid) {
    return {
      id: 'policy',
      status: 'fail',
      detail: st.error || 'policy.json is invalid.',
      meta: st,
    };
  }
  const sigNote = st.signed ? `signed v${st.sigVersion || 1} by ${st.signer}` : 'unsigned';
  return {
    id: 'policy',
    status: 'ok',
    detail: `Policy v${st.version} valid (${sigNote}, hash ${st.hash.slice(0, 14)}…).`,
    meta: st,
  };
}

function checkIntegrity(homeDir, opts = {}) {
  const p = join(homeDir, 'policy.json');
  const sig = policySigPath(p);
  const st = policyStatus({
    policyFile: p,
    sigFile: sig,
    ...(opts.rootDir ? { rootDir: opts.rootDir } : {}),
  });
  if (st.missing || !st.sigPresent) {
    return {
      id: 'integrity',
      status: 'warn',
      detail: 'No policy.json.sig v2 integrity pin present. Run `node mcp/keystore-cli.mjs sign-policy --v2` to pin mcp/ and SKILL.md.',
      meta: st,
    };
  }
  if (!st.valid && String(st.error || '').includes('INTEGRITY_MISMATCH')) {
    return {
      id: 'integrity',
      status: 'fail',
      detail: st.error,
      meta: st,
    };
  }
  if (st.sigVersion === 2 && st.integrityVerified) {
    return {
      id: 'integrity',
      status: 'ok',
      detail: `policy.json.sig v2 integrity verified (${st.integrityFileCount} pinned files, manifest ${st.manifestHash.slice(0, 14)}…).`,
      meta: st,
    };
  }
  return {
    id: 'integrity',
    status: 'warn',
    detail: 'policy.json.sig is v1 (policy-only). Upgrade with `node mcp/keystore-cli.mjs sign-policy --v2` to pin mcp/ and SKILL.md.',
    meta: st,
  };
}

function checkBreaker(homeDir) {
  const doc = getBreakerState({ homeDir });
  if (doc.state === BREAKER_STATES.TRIPPED) {
    return {
      id: 'breaker',
      status: 'fail',
      detail: `Circuit breaker TRIPPED (${doc.triggered_rule || 'locked'}: ${doc.reason || 'manual lock'}).`,
      meta: doc,
    };
  }
  if (doc.state === BREAKER_STATES.THROTTLED) {
    return {
      id: 'breaker',
      status: 'warn',
      detail: `Circuit breaker THROTTLED (${doc.triggered_rule || 'anomaly'}: ${doc.reason || ''}).`,
      meta: doc,
    };
  }
  return {
    id: 'breaker',
    status: 'ok',
    detail: 'Circuit breaker ARMED.',
    meta: doc,
  };
}

function checkAudit(homeDir) {
  const res = verifyAuditChain({ homeDir });
  if (!res.ok) {
    return {
      id: 'audit',
      status: 'fail',
      detail: `audit.jsonl integrity FAILED: ${res.error}`,
      meta: res,
    };
  }
  return {
    id: 'audit',
    status: 'ok',
    detail:
      res.count === 0
        ? 'audit.jsonl not created yet (clean genesis).'
        : `audit.jsonl hash-chain verified (${res.count} entries, head ${res.headHash.slice(0, 14)}…).`,
    meta: res,
  };
}

async function checkRpc({ rpcUrl, chainId, offline, jrpcFn = jrpc }) {
  if (offline) {
    return { id: 'rpc', status: 'skip', detail: 'Skipped (--offline).' };
  }
  const url =
    String(rpcUrl || process.env.BLACKSMITH_RPC_URL || '').trim() ||
    alchRpc(alchKey(process.env.ALCHEMY_API_KEY || ''), Number(chainId || 1));
  if (!url) {
    return {
      id: 'rpc',
      status: 'skip',
      detail: 'No --rpc or ALCHEMY_API_KEY configured; pass --rpc <url> to test connectivity.',
    };
  }
  try {
    const [cidHex, blkHex] = await Promise.all([
      jrpcFn(url, 'eth_chainId', [], 5000),
      jrpcFn(url, 'eth_blockNumber', [], 5000),
    ]);
    const gotChain = Number(cidHex);
    const block = Number(blkHex);
    if (chainId != null && Number(chainId) !== gotChain) {
      return {
        id: 'rpc',
        status: 'fail',
        detail: `RPC chainId ${gotChain} does not match expected chain ${chainId}.`,
        meta: { chainId: gotChain, block },
      };
    }
    return {
      id: 'rpc',
      status: 'ok',
      detail: `RPC reachable (chainId ${gotChain}, head block ${block}).`,
      meta: { chainId: gotChain, block },
    };
  } catch (e) {
    return {
      id: 'rpc',
      status: 'fail',
      detail: `RPC unreachable: ${(e && e.message) || e}`,
    };
  }
}

export async function runDoctor(opts = {}) {
  const homeDir = opts.homeDir ? resolve(opts.homeDir) : blacksmithHome();
  const ns = activeNamespace(opts.namespace);
  const checks = [
    checkNodeVersion(),
    checkSignerBackend(),
    checkPermissions(homeDir, ns),
    checkPolicy(homeDir, { rootDir: opts.rootDir }),
    checkIntegrity(homeDir, { rootDir: opts.rootDir }),
    checkBreaker(homeDir),
    checkAudit(homeDir),
    await checkRpc({
      rpcUrl: opts.rpcUrl,
      chainId: opts.chainId != null ? Number(opts.chainId) : null,
      offline: Boolean(opts.offline),
      jrpcFn: opts.jrpcFn || jrpc,
    }),
  ];
  const failed = checks.filter((c) => c.status === 'fail');
  const warned = checks.filter((c) => c.status === 'warn');
  return {
    ok: failed.length === 0,
    homeDir,
    ...(ns ? { namespace: ns } : {}),
    summary: {
      total: checks.length,
      ok: checks.filter((c) => c.status === 'ok').length,
      warn: warned.length,
      fail: failed.length,
      skip: checks.filter((c) => c.status === 'skip').length,
    },
    checks,
  };
}

export function formatDoctorReport(report) {
  const lines = [`Blacksmith Wallet Doctor (${report.homeDir})`];
  if (report.namespace) lines.push(`Namespace: ${report.namespace}`);
  lines.push('');
  for (const c of report.checks) {
    const tag = c.status.toUpperCase().padEnd(4);
    lines.push(`  [${tag}] ${c.id.padEnd(16)} ${c.detail}`);
  }
  lines.push('');
  lines.push(
    report.ok
      ? `Result: PASS (${report.summary.ok} ok, ${report.summary.warn} warn, ${report.summary.skip} skip)`
      : `Result: FAIL (${report.summary.fail} failed, ${report.summary.warn} warn)`,
  );
  return lines.join('\n') + '\n';
}

export async function runDoctorCli(argv, io = {}) {
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const flags = parseDoctorArgs(argv);
  if (flags.help) {
    stdout(USAGE);
    return { exitCode: 0, help: true };
  }
  const report = await runDoctor({
    homeDir: flags.home,
    rpcUrl: flags.rpc,
    chainId: flags.chain != null ? Number(flags.chain) : null,
    namespace: flags.namespace,
    offline: Boolean(flags.offline),
    jrpcFn: io.jrpcFn,
  });
  if (flags.json) {
    stdout(JSON.stringify(report, null, 2) + '\n');
  } else {
    stdout(formatDoctorReport(report));
  }
  return { exitCode: report.ok ? 0 : 1, report };
}

const isMain = process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);
if (isMain) {
  runDoctorCli(process.argv.slice(2))
    .then((r) => process.exit(r.exitCode))
    .catch((e) => {
      process.stderr.write(((e && e.message) || String(e)) + '\n');
      process.exit(1);
    });
}
