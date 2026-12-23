#!/usr/bin/env node
/**
 * Human-in-the-Loop (HITL) approval queue and audit ledger operator CLI.
 * Works directly against BLACKSMITH_HOME or over signerd Unix socket IPC.
 * Zero npm dependencies.
 */
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keystorePath, readPassphrase, withPasswordFile } from './keystore.mjs';
import {
  approvalDigest,
  approveRequest,
  getApproval,
  listApprovals,
  rejectRequest,
} from './approvals.mjs';
import { exportAuditLog, readAuditLog, verifyAuditChain } from './audit.mjs';
import { shouldUseSignerd, signerdCall } from './daemon/client.mjs';

const USAGE = `Usage: node mcp/approve-cli.mjs <command> [args] [options]

Approval queue commands:
  list [--status pending|approved|rejected|expired|consumed] [--json]
  inspect <approval_id|userOpHash> [--json]
  approve <approval_id|userOpHash> [--summary-hash <0x...>] [--note <text>] [--signature <0x...> --approver <0x...>] [--cosigner-cmd <cmd>] [--json]
  reject <approval_id|userOpHash> [--approver <id>] [--note <text>] [--json]

Audit ledger commands:
  audit verify [--file <path>] [--json]
  audit list [--event <NAME>] [--hash <0x...>] [--limit <N>] [--json]
  audit export [--format json|csv] [--out <path>] [--event <NAME>] [--hash <0x...>] [--limit <N>]

Global options:
  --signerd <socketPath>   Connect to signerd over Unix domain socket
  --local                  Read/write BLACKSMITH_HOME directly (skip signerd)
  --json                   Output structured JSON
  -h, --help               Show this help
`;

export function parseArgs(argv) {
  const pos = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      flags.help = true;
    } else if (a === '--json' || a === '--local') {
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
  return { pos, flags };
}

function runCosignerCmd(cmd, { approvalId, digest, record }) {
  const res = spawnSync(cmd, {
    shell: true,
    encoding: 'utf8',
    input: JSON.stringify({ approval_id: approvalId, digest, record }) + '\n',
    env: {
      ...process.env,
      BLACKSMITH_APPROVAL_ID: approvalId,
      BLACKSMITH_APPROVAL_DIGEST: digest,
      BLACKSMITH_USEROP_HASH: record.user_op_hash,
    },
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`cosigner command exited with ${res.status}: ${String(res.stderr || res.stdout || '').trim()}`);
  }
  try {
    return JSON.parse(String(res.stdout || '').trim());
  } catch {
    throw new Error('cosigner command must output JSON on stdout (e.g. {"signer":"0x...","signature":"0x..."}).');
  }
}

function formatRecord(r) {
  const lines = [
    `approval_id:  ${r.approval_id}`,
    `status:       ${r.status}`,
    `userOpHash:   ${r.user_op_hash}`,
    `chain_id:     ${r.chain_id ?? 'unknown'}`,
    `sender:       ${r.sender}`,
    `digest:       ${approvalDigest(r)}`,
    ...(r.wysiwys_summary_hash ? [`summaryHash:  ${r.wysiwys_summary_hash}`] : []),
    `created_at:   ${new Date(Number(r.created_at)).toISOString()}`,
    `expires_at:   ${new Date(Number(r.expires_at)).toISOString()}`,
    `triggers:     ${(r.triggers || []).join('; ') || 'none'}`,
  ];
  if (r.wysiwys_lines && r.wysiwys_lines.length) {
    lines.push('wysiwys_summary:');
    r.wysiwys_lines.forEach((line) => lines.push(`  ${line}`));
  }
  if (r.decoded_calls && r.decoded_calls.length) {
    lines.push('decoded_calls:');
    r.decoded_calls.forEach((c, i) => {
      lines.push(`  ${i + 1}. ${c.kind || 'call'} to=${c.to} value_wei=${c.value_wei}${c.recipient ? ` recipient=${c.recipient}` : ''}${c.amount ? ` amount=${c.amount}` : ''}`);
    });
  }
  if (r.simulation_diff && r.simulation_diff.summary) {
    lines.push(`simulation:   ${r.simulation_diff.summary}`);
  }
  if (r.decision) {
    lines.push(`decision:     by=${r.decision.by} method=${r.decision.method} at=${new Date(Number(r.decision.at)).toISOString()}${r.decision.note ? ` note="${r.decision.note}"` : ''}`);
  }
  if (r.consumed_at) {
    lines.push(`consumed_at:  ${new Date(Number(r.consumed_at)).toISOString()}`);
  }
  return lines.join('\n');
}

export async function runCli(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const { pos, flags } = parseArgs(argv);
  if (flags.help || !pos.length) {
    stdout.write(USAGE);
    return 0;
  }
  if (flags.signerd) {
    process.env.BLACKSMITH_SIGNERD_SOCK = flags.signerd;
  }
  const useDaemon = !flags.local && shouldUseSignerd();
  const cmd = pos[0];

  if (cmd === 'list') {
    const rows = useDaemon
      ? await signerdCall('approvals.list', { status: flags.status || '' })
      : listApprovals({ status: flags.status || '' });
    if (flags.json) {
      stdout.write(JSON.stringify(rows, null, 2) + '\n');
      return 0;
    }
    if (!rows.length) {
      stdout.write('No approvals found.\n');
      return 0;
    }
    for (const r of rows) {
      stdout.write(
        `${r.approval_id}  ${String(r.status).padEnd(9)}  chain=${r.chain_id ?? '?'}  op=${r.user_op_hash}  expires=${new Date(Number(r.expires_at)).toISOString()}\n`,
      );
    }
    return 0;
  }

  if (cmd === 'inspect') {
    const id = pos[1];
    if (!id) throw new Error('inspect requires <approval_id|userOpHash>.');
    const rec = useDaemon ? await signerdCall('approvals.get', { id }) : getApproval(id);
    if (!rec) throw new Error(`Approval ${id} not found.`);
    if (flags.json) {
      stdout.write(JSON.stringify({ ...rec, digest: approvalDigest(rec) }, null, 2) + '\n');
    } else {
      stdout.write(formatRecord(rec) + '\n');
    }
    return 0;
  }

  if (cmd === 'approve') {
    const id = pos[1];
    if (!id) throw new Error('approve requires <approval_id|userOpHash>.');
    const expectedSummaryHash = flags['summary-hash'] || '';
    let rec;
    if (flags['cosigner-cmd']) {
      if (useDaemon) {
        const snap = await signerdCall('approvals.get', { id });
        const cosigned = runCosignerCmd(flags['cosigner-cmd'], {
          approvalId: snap.approval_id,
          digest: approvalDigest(snap),
          record: snap,
        });
        if (!cosigned.signature) {
          throw new Error('signerd IPC requires an ECDSA signature from --cosigner-cmd (or use --local for custom verified hooks).');
        }
        rec = await signerdCall('approvals.approve', {
          id: snap.approval_id,
          approver: cosigned.signer || flags.approver || '',
          signature: cosigned.signature,
          expectedSummaryHash,
          note: flags.note || '',
        });
      } else {
        rec = await approveRequest(id, {
          approver: flags.approver || '',
          expectedSummaryHash,
          note: flags.note || '',
          cosigner: (ctx) => runCosignerCmd(flags['cosigner-cmd'], ctx),
        });
      }
    } else if (flags.signature) {
      rec = useDaemon
        ? await signerdCall('approvals.approve', {
            id,
            approver: flags.approver || '',
            signature: flags.signature,
            expectedSummaryHash,
            note: flags.note || '',
          })
        : await approveRequest(id, {
            approver: flags.approver || '',
            expectedSummaryHash,
            signature: flags.signature,
            note: flags.note || '',
          });
    } else if (useDaemon) {
      rec = await signerdCall('approvals.approve', {
        id,
        useOwnerKeystore: true,
        expectedSummaryHash,
        note: flags.note || '',
      });
    } else {
      const pass = readPassphrase({ interactive: true });
      if (!pass) {
        throw new Error('Set BLACKSMITH_KEYSTORE_PASS_FILE (mode 0600) or pass --signature / --cosigner-cmd.');
      }
      rec = await withPasswordFile(
        (pw) =>
          approveRequest(id, {
            keystoreFile: keystorePath(),
            passwordFile: pw,
            expectedSummaryHash,
            note: flags.note || '',
          }),
        pass,
      );
    }

    if (flags.json) {
      stdout.write(JSON.stringify(rec, null, 2) + '\n');
    } else {
      stdout.write(`Approved ${rec.approval_id} (${rec.user_op_hash}) by ${rec.decision.by} via ${rec.decision.method}.\n`);
    }
    return 0;
  }

  if (cmd === 'reject') {
    const id = pos[1];
    if (!id) throw new Error('reject requires <approval_id|userOpHash>.');
    const rec = useDaemon
      ? await signerdCall('approvals.reject', { id, approver: flags.approver || 'operator', note: flags.note || '' })
      : rejectRequest(id, { approver: flags.approver || 'operator', note: flags.note || '' });
    if (flags.json) {
      stdout.write(JSON.stringify(rec, null, 2) + '\n');
    } else {
      stdout.write(`Rejected ${rec.approval_id} (${rec.user_op_hash}).\n`);
    }
    return 0;
  }

  if (cmd === 'audit') {
    const sub = pos[1] || 'verify';
    if (sub === 'verify') {
      const res = useDaemon && !flags.file
        ? await signerdCall('audit.verify')
        : verifyAuditChain({ filePath: flags.file });
      if (flags.json) {
        stdout.write(JSON.stringify(res, null, 2) + '\n');
      } else if (res.ok) {
        stdout.write(`Audit chain OK: ${res.count} entries, head ${res.headHash}\n`);
      } else {
        stderr.write(`Audit chain FAILED: ${res.error}\n`);
      }
      return res.ok ? 0 : 1;
    }

    if (sub === 'list') {
      const query = {
        event: flags.event || '',
        userOpHash: flags.hash || '',
        limit: flags.limit ? Number(flags.limit) : null,
      };
      const rows = useDaemon ? await signerdCall('audit.list', query) : readAuditLog(query);
      if (flags.json) {
        stdout.write(JSON.stringify(rows, null, 2) + '\n');
        return 0;
      }
      for (const r of rows) {
        stdout.write(
          `#${r.seq}  ${new Date(Number(r.ts)).toISOString()}  ${String(r.event).padEnd(18)}  ${String(r.decision || '-').padEnd(8)}  ${r.user_op_hash || r.account || '-'}\n`,
        );
      }
      return 0;
    }

    if (sub === 'export') {
      const format = flags.format || 'json';
      const query = {
        format,
        event: flags.event || '',
        userOpHash: flags.hash || '',
        limit: flags.limit ? Number(flags.limit) : null,
      };
      const data = useDaemon
        ? (await signerdCall('audit.export', query)).data
        : exportAuditLog(query);
      if (flags.out) {
        writeFileSync(flags.out, data, { mode: 0o600 });
        stdout.write(`Exported audit log (${format}) to ${flags.out}\n`);
      } else {
        stdout.write(data);
      }
      return 0;
    }

    throw new Error(`Unknown audit subcommand "${sub}". Use verify, list, or export.`);
  }

  throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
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
