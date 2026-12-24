#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { getTools, callTool } from './tools.mjs';
import { resolveProfile } from './profiles.mjs';
import { normalizeNamespace } from './namespace.mjs';

let cliProfile;
let cliNamespace;
for (let i = 2; i < process.argv.length; i++) {
  const arg = process.argv[i];
  if (arg === '--signerd' && process.argv[i + 1]) {
    process.env.BLACKSMITH_SIGNERD_SOCK = process.argv[++i];
  } else if (arg === '--profile' && process.argv[i + 1]) {
    cliProfile = process.argv[++i];
  } else if (arg.startsWith('--profile=')) {
    cliProfile = arg.slice('--profile='.length);
  } else if (arg === '--namespace' && process.argv[i + 1]) {
    cliNamespace = process.argv[++i];
  } else if (arg.startsWith('--namespace=')) {
    cliNamespace = arg.slice('--namespace='.length);
  }
}

let ACTIVE_PROFILE;
let ACTIVE_NAMESPACE = '';
try {
  ACTIVE_PROFILE = resolveProfile(cliProfile);
  if (cliNamespace !== undefined) {
    ACTIVE_NAMESPACE = normalizeNamespace(cliNamespace);
    if (ACTIVE_NAMESPACE) process.env.BLACKSMITH_NAMESPACE = ACTIVE_NAMESPACE;
  } else {
    ACTIVE_NAMESPACE = normalizeNamespace(process.env.BLACKSMITH_NAMESPACE || '');
  }
} catch (e) {
  process.stderr.write(((e && e.message) || String(e)) + '\n');
  process.exit(1);
}
const ADVERTISED_TOOLS = getTools(ACTIVE_PROFILE);

const SERVER_INFO = { name: 'blacksmith-v1-wallet', version: '0.2.0' };
const INSTRUCTIONS = [
  'Blacksmith wallet (Kernel 0.2.1 through 0.2.4 / EntryPoint v0.6 default, plus ERC-7579 / Kernel v3 / EntryPoint v0.7 adapter on Ethereum, Base, Arbitrum, Optimism, and Polygon).',
  'Reads and drafts over JSON-RPC. Signing uses a local encrypted keystore and Kernel v2 session keys; private keys never appear in tool results.',
  'submit_userop is dry-run unless live:true and policy.json allows it. Direct EntryPoint.handleOps — no bundler. Prefer session keys for agent sends. The human page is the local freeze. A hosted copy can lag it.',
  'PQ tools (pq_inspect_vault, pq_draft_intent, pq_explain_envelope, pq_simulate_envelope, pq_deliver_envelope) are strictly non-custodial: MCP never holds, unlocks, or signs with PQ keys.',
  ACTIVE_PROFILE !== 'operator' && ACTIVE_PROFILE !== 'owner' ? `Active capability profile: ${ACTIVE_PROFILE}.` : '',
]
  .filter(Boolean)
  .join(' ');

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

const reply = (id, result) => send({ jsonrpc: '2.0', id, result });
const fail = (id, code, message) => send({ jsonrpc: '2.0', id, error: { code, message } });

async function handle(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    fail(null, -32600, 'Invalid Request');
    return;
  }
  const { id, method, params } = msg;
  const isReq = id !== undefined && id !== null;
  if (typeof method !== 'string') {
    if (isReq) fail(id, -32600, 'Invalid Request');
    return;
  }
  try {
    switch (method) {
      case 'initialize': {
        if (!isReq) return;
        const requested = params && typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
        reply(id, {
          protocolVersion: requested || '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
          instructions: INSTRUCTIONS,
        });
        return;
      }
      case 'ping':
        if (isReq) reply(id, {});
        return;
      case 'tools/list':
        if (isReq) reply(id, { tools: ADVERTISED_TOOLS });
        return;
      case 'resources/list':
        if (isReq) reply(id, { resources: [] });
        return;
      case 'prompts/list':
        if (isReq) reply(id, { prompts: [] });
        return;
      case 'tools/call': {
        if (!isReq) return;
        const name = params && params.name;
        const args = params && params.arguments;
        if (typeof name !== 'string' || (args !== undefined && (typeof args !== 'object' || args === null || Array.isArray(args)))) {
          fail(id, -32602, 'Invalid params');
          return;
        }
        try {
          const text = await callTool(name, args || {}, { profile: ACTIVE_PROFILE });
          reply(id, { content: [{ type: 'text', text }] });
        } catch (e) {
          if (e && e.code === -32602) {
            fail(id, -32602, e.message);
            return;
          }
          reply(id, { content: [{ type: 'text', text: (e && e.message) || 'Tool failed.' }], isError: true });
        }
        return;
      }
      default:
        if (isReq) fail(id, -32601, `Method not found: ${method}`);
    }
  } catch (e) {
    if (isReq) fail(id, -32603, (e && e.message) || 'Internal error');
  }
}

const rl = createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  const t = line.trim();
  if (!t) return;
  let msg;
  try {
    msg = JSON.parse(t);
  } catch {
    fail(null, -32700, 'Parse error');
    return;
  }
  handle(msg).catch((e) => {
    try {
      fail(msg && msg.id !== undefined ? msg.id : null, -32603, (e && e.message) || 'Internal error');
    } catch {
    }
  });
});
