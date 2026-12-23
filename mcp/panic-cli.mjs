#!/usr/bin/env node
/**
 * Emergency kill switch (`blacksmith panic`) and circuit breaker operator CLI.
 * Immediately trips the circuit breaker, locks owner/relayer/session keystores,
 * drops local session keys, drafts on-chain disable callData for active sessions,
 * records a PANIC event in audit.jsonl, and dispatches a best-effort webhook alert.
 * Zero npm dependencies.
 */
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SESSION_KEY_VALIDATOR,
  encodeExecute,
  encodeExecuteBatch,
  isAddress,
} from '../onchain-ui/kernel.mjs';
import {
  keystoreLock,
  keystorePath,
  readPassphrase,
  relayerLock,
  withPasswordFile,
} from './keystore.mjs';
import {
  encodeDisableSessionExecute,
  sessionDropAllLocal,
  sessionListLocal,
  sessionLock,
} from './session.mjs';
import { encodeSessionDisableCall, purgeAllSignedSessions } from './aa-sign.mjs';
import { blacksmithHome, loadPolicy } from './policy.mjs';
import { recordAuditSafe } from './audit.mjs';
import {
  BREAKER_STATES,
  breakerResetDigest,
  dispatchWebhookAlert,
  getBreakerState,
  resetBreaker,
  tripBreaker,
} from './monitor.mjs';
import { shouldUseSignerd, signerdCall } from './daemon/client.mjs';
import { executeFreezeAll } from './freeze-all.mjs';

const USAGE = `Usage: node mcp/panic-cli.mjs [panic|freeze-all|status|reset] [options]

Emergency kill switch (default command: panic):
  panic [--reason <text>] [--account <0x...>] [--extra-session <0x...>] [--keep-sessions] [--json]
    1. Immediately trips circuit breaker (breaker.json -> TRIPPED)
    2. Locks owner, relayer, and session keystores in memory
    3. Drops local session keys from sessions.json (unless --keep-sessions)
    4. Drafts on-chain SessionKeyValidator.disable() callData for dropped/extra sessions
    5. Records PANIC in audit.jsonl and fires best-effort webhook alert

One-click cross-chain Freeze-All:
  freeze-all [--chains 1,8453,42161,10,137] [--account <0x...>] [--validator <0x...>] [--spend-hook <0x...>] [--extra-session <0x...>] [--reason <text>] [--json]
    Atomically trips breaker across root & namespaces, tombstones all active session keys,
    revokes active delegations, bumps epoch, and outputs per-chain bumpEpoch/pause/disable payloads.

Circuit breaker management:
  status [--json]
  reset [--note <text>] [--signature <0x...> --approver <0x...>] [--json]

Global options:
  --signerd <socketPath>   Connect to signerd over Unix domain socket
  --local                  Act directly on BLACKSMITH_HOME (skip signerd)
  --json                   Output structured JSON
  -h, --help               Show this help
`;

export function parseArgs(argv) {
  const pos = [];
  const flags = { 'extra-session': [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      flags.help = true;
    } else if (a === '--json' || a === '--local' || a === '--keep-sessions') {
      flags[a.slice(2)] = true;
    } else if (a === '--extra-session' && i + 1 < argv.length) {
      flags['extra-session'].push(argv[++i]);
    } else if (a.startsWith('--extra-session=')) {
      flags['extra-session'].push(a.slice('--extra-session='.length));
    } else if (a.startsWith('--') && a.includes('=')) {
      const idx = a.indexOf('=');
      flags[a.slice(2, idx)] = a.slice(idx + 1);
    } else if (a.startsWith('--') && i + 1 < argv.length) {
      flags[a.slice(2)] = argv[++i];
    } else {
      pos.push(a);
    }
  }
  return { pos, flags };
}

function buildDisableDrafts(sessionAddresses) {
  const unique = [...new Set(sessionAddresses.map((a) => String(a || '').trim().toLowerCase()).filter(isAddress))];
  const individual = unique.map((sk) => ({
    session: sk,
    callData: encodeDisableSessionExecute(sk),
  }));
  let batchCallData = '';
  if (unique.length === 1) {
    batchCallData = individual[0].callData;
  } else if (unique.length > 1) {
    batchCallData = encodeExecuteBatch(
      unique.map((sk) => ({
        to: SESSION_KEY_VALIDATOR,
        value: 0n,
        data: encodeSessionDisableCall(sk),
      })),
    );
  }
  return { individual, batchCallData };
}

/**
 * Execute the emergency panic kill switch.
 * Works locally and/or via signerd; never fails to trip the local breaker if signerd is unreachable.
 */
export async function runPanic({
  reason = 'Emergency panic kill switch triggered',
  actor = 'operator',
  account = '',
  extraSessions = [],
  keepSessions = false,
  useDaemon = false,
  now = Date.now(),
  homeDir = blacksmithHome(),
  fetchFn = globalThis.fetch,
} = {}) {
  let pol = null;
  try {
    pol = loadPolicy();
  } catch {
  }

  let daemonResult = null;
  let daemonError = '';
  if (useDaemon) {
    try {
      daemonResult = await signerdCall('panic', { reason, actor, keepSessions });
    } catch (e) {
      daemonError = (e && e.message) || String(e);
    }
  }

  let breaker;
  let droppedSessions = [];

  if (daemonResult) {
    breaker = daemonResult.breaker;
    droppedSessions = Array.isArray(daemonResult.droppedSessions) ? daemonResult.droppedSessions : [];
    keystoreLock();
    relayerLock();
    sessionLock();
  } else {
    breaker = tripBreaker({
      reason,
      rule: 'manual_panic',
      actor,
      policy: pol,
      now,
      homeDir,
      fetchFn,
    });
    keystoreLock();
    relayerLock();
    sessionLock('*');
    purgeAllSignedSessions();
    if (keepSessions) {
      droppedSessions = sessionListLocal().map((k) => k.address);
    } else {
      droppedSessions = sessionDropAllLocal(undefined, {
        bumpEpoch: true,
        reason,
        actor,
        account: isAddress(account) ? account.toLowerCase() : '',
        now,
      });
    }
    recordAuditSafe(
      {
        event: 'PANIC',
        account: isAddress(account) ? account.toLowerCase() : '',
        actor,
        decision: BREAKER_STATES.TRIPPED,
        result: 'panic_executed',
        details: {
          reason,
          keep_sessions: keepSessions,
          dropped_sessions_count: keepSessions ? 0 : droppedSessions.length,
          session_keys: droppedSessions,
          ...(daemonError ? { daemon_fallback: daemonError } : {}),
        },
      },
      { homeDir, now },
    );
  }

  const allDisableTargets = [...droppedSessions, ...(Array.isArray(extraSessions) ? extraSessions : [])];
  const { individual, batchCallData } = buildDisableDrafts(allDisableTargets);

  void dispatchWebhookAlert(
    {
      event: 'PANIC',
      state: breaker.state,
      reason,
      actor,
      account: isAddress(account) ? account.toLowerCase() : '',
      dropped_sessions_count: keepSessions ? 0 : droppedSessions.length,
    },
    { policy: pol, fetchFn },
  );

  return {
    ok: true,
    viaDaemon: Boolean(daemonResult),
    ...(daemonError ? { daemonFallback: daemonError } : {}),
    breaker,
    locked: { owner: true, relayer: true, session: true },
    keepSessions,
    droppedSessions: keepSessions ? [] : droppedSessions,
    disableDrafts: individual,
    batchDisableCallData: batchCallData,
    account: isAddress(account) ? account.toLowerCase() : '',
  };
}

export async function runCli(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const { pos, flags } = parseArgs(argv);
  if (flags.help) {
    stdout.write(USAGE);
    return 0;
  }
  if (flags.signerd) {
    process.env.BLACKSMITH_SIGNERD_SOCK = flags.signerd;
  }
  const useDaemon = !flags.local && shouldUseSignerd();
  const cmd = pos[0] || 'panic';

  if (cmd === 'status') {
    const doc = useDaemon ? await signerdCall('breaker.status') : getBreakerState();
    const out = {
      ...doc,
      ...(doc.state !== BREAKER_STATES.ARMED && !doc.reset_digest ? { reset_digest: breakerResetDigest(doc) } : {}),
    };
    if (flags.json) {
      stdout.write(JSON.stringify(out, null, 2) + '\n');
    } else {
      stdout.write(`state: ${out.state}\n`);
      if (out.triggered_rule) stdout.write(`rule:  ${out.triggered_rule}\n`);
      if (out.reason) stdout.write(`reason: ${out.reason}\n`);
      if (out.cooldown_until) stdout.write(`cooldown_until: ${new Date(Number(out.cooldown_until)).toISOString()}\n`);
      if (out.reset_digest) stdout.write(`reset_digest: ${out.reset_digest}\n`);
    }
    return 0;
  }

  if (cmd === 'reset') {
    let rec;
    if (flags.signature) {
      rec = useDaemon
        ? await signerdCall('breaker.reset', {
            approver: flags.approver || '',
            signature: flags.signature,
            note: flags.note || '',
          })
        : await resetBreaker({
            approver: flags.approver || '',
            signature: flags.signature,
            note: flags.note || '',
          });
    } else if (useDaemon) {
      rec = await signerdCall('breaker.reset', {
        useOwnerKeystore: true,
        note: flags.note || '',
      });
    } else {
      const pass = readPassphrase({ interactive: true });
      if (!pass) {
        throw new Error('Set BLACKSMITH_KEYSTORE_PASS_FILE (mode 0600) or pass --signature --approver.');
      }
      rec = await withPasswordFile(
        (pw) => resetBreaker({ keystoreFile: keystorePath(), passwordFile: pw, note: flags.note || '' }),
        pass,
      );
    }
    if (flags.json) {
      stdout.write(JSON.stringify(rec, null, 2) + '\n');
    } else {
      stdout.write(`Circuit breaker reset to ${rec.state}.\n`);
    }
    return 0;
  }

  if (cmd === 'freeze-all' || cmd === 'freeze') {
    const chainArg = flags.chains ? String(flags.chains).split(',').map((s) => s.trim()).filter(Boolean) : undefined;
    const res = useDaemon
      ? await signerdCall('freeze.all', {
          reason: flags.reason || 'Cross-chain Freeze-All kill switch triggered',
          account: flags.account || '',
          chains: chainArg,
          validator: flags.validator || '',
          spendHook: flags['spend-hook'] || '',
          extraSessions: flags['extra-session'] || [],
          keepSessions: Boolean(flags['keep-sessions']),
        })
      : await executeFreezeAll({
          reason: flags.reason || 'Cross-chain Freeze-All kill switch triggered',
          account: flags.account || '',
          chains: chainArg,
          validator: flags.validator || '',
          spendHook: flags['spend-hook'] || '',
          extraSessions: flags['extra-session'] || [],
          keepSessions: Boolean(flags['keep-sessions']),
        });
    if (flags.json) {
      stdout.write(JSON.stringify(res, null, 2) + '\n');
    } else {
      stdout.write(`FREEZE-ALL EXECUTED — breaker is now ${res.breaker.state} (epoch ${res.revocationEpoch}).\n`);
      stdout.write(`Tombstoned ${res.tombstonedSessions.length} session key(s), revoked ${res.revokedDelegations.length} delegation(s).\n`);
      stdout.write(`Per-chain revocation payloads prepared for chains: ${res.chains.join(', ')}.\n`);
      for (const p of res.perChainPayloads || []) {
        stdout.write(`- [${p.chainId} ${p.chainName}] bumpEpoch=${p.erc7579.bumpEpochCallData} invalidateNonce=${p.kernelV2.invalidateNonceCallData}\n`);
      }
    }
    return 0;
  }

  if (cmd === 'panic') {
    const res = await runPanic({
      reason: flags.reason || 'Emergency panic kill switch triggered',
      account: flags.account || '',
      extraSessions: flags['extra-session'] || [],
      keepSessions: Boolean(flags['keep-sessions']),
      useDaemon,
    });
    if (flags.json) {
      stdout.write(JSON.stringify(res, null, 2) + '\n');
    } else {
      stdout.write(`PANIC EXECUTED — circuit breaker is now ${res.breaker.state}.\n`);
      stdout.write(`Locked owner, relayer, and session keystores.\n`);
      stdout.write(
        res.keepSessions
          ? `Kept local sessions (--keep-sessions).\n`
          : `Dropped ${res.droppedSessions.length} local session key(s).\n`,
      );
      if (res.disableDrafts.length) {
        stdout.write(`On-chain SessionKeyValidator.disable() callData drafts:\n`);
        for (const d of res.disableDrafts) {
          stdout.write(`- ${d.session}: ${d.callData}\n`);
        }
        if (res.disableDrafts.length > 1) {
          stdout.write(`Batched disable executeBatch callData:\n${res.batchDisableCallData}\n`);
        }
      }
    }
    return 0;
  }

  stderr.write(`Unknown command "${cmd}". Run with --help for usage.\n`);
  return 1;
}

const isMain = process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);
if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((e) => {
      process.stderr.write(`error: ${(e && e.message) || e}\n`);
      process.exit(1);
    });
}
