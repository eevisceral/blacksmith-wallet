#!/usr/bin/env node
/**
 * Local-only Blacksmith Companion HTTP Server (`mcp/companion-server.mjs`).
 * Binds strictly to 127.0.0.1 with Host DNS-rebinding guard, Origin / Sec-Fetch-Site
 * CSRF guard, per-boot 256-bit Bearer token auth, and X-Blacksmith-CSRF header
 * verification on all state-changing endpoints.
 * Exposes read-only status (circuit breaker, sessions, global budget, telemetry,
 * safety attestation) and the pending HITL WYSIWYS approval queue (approve/deny
 * with strict summaryHash binding). Zero runtime npm dependencies.
 */
import { isEntrypoint } from './entrypoint.mjs';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import {
  approveRequest,
  getApproval,
  listApprovals,
  rejectRequest,
  verifyApprovalWysiwys,
} from './approvals.mjs';
import { generateSafetyAttestation } from './attestation.mjs';
import { getGlobalBudgetStatus } from './global-budget.mjs';
import { getBreakerState } from './monitor.mjs';
import { blacksmithHome, loadPolicy, policyStatus } from './policy.mjs';
import { sessionListLocal, sessionStatus } from './session.mjs';
import { getMetricsSnapshot } from './telemetry.mjs';
import { listTombstones } from './tombstone.mjs';
import { defaultRepoRoot } from './integrity.mjs';

const MAX_BODY_BYTES = 64 * 1024;
const LOOPBACK_HOST_RE = /^(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$/i;
const LOOPBACK_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$/i;

function safeEqual(expected, actual) {
  const a = Buffer.from(String(expected || ''), 'utf8');
  const b = Buffer.from(String(actual || ''), 'utf8');
  if (a.length === 0 || a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function readTokenFileStrict(tokenFile) {
  const f = String(tokenFile || '').trim();
  if (!f) return '';
  if (!existsSync(f)) throw new Error(`companion: token file does not exist: ${f}`);
  if ((statSync(f).mode & 0o077) !== 0) {
    throw new Error(`companion: token file ${f} must be mode 0600.`);
  }
  const tok = readFileSync(f, 'utf8').replace(/\r?\n$/, '').trim();
  if (!tok) throw new Error(`companion: token file ${f} is empty.`);
  return tok;
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const payload = JSON.stringify(body) + '\n';
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'",
    ...extraHeaders,
  });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request body exceeds 64 KiB limit.');
        err.statusCode = 413;
        rejectBody(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolveBody({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('Request body must be a JSON object.');
          err.statusCode = 400;
          rejectBody(err);
          return;
        }
        resolveBody(parsed);
      } catch {
        const err = new Error('Request body is not valid JSON.');
        err.statusCode = 400;
        rejectBody(err);
      }
    });
    req.on('error', (err) => rejectBody(err));
  });
}

function extractBearer(req) {
  const header = String(req.headers.authorization || '').trim();
  if (!header.toLowerCase().startsWith('bearer ')) return '';
  return header.slice(7).trim();
}

function isOriginAllowed(origin, allowedOrigins) {
  if (!origin) return true;
  if (allowedOrigins && allowedOrigins.length > 0) {
    return allowedOrigins.includes(origin);
  }
  return LOOPBACK_ORIGIN_RE.test(origin);
}

/**
 * Start the localhost-only Blacksmith Companion HTTP server.
 */
export async function startCompanionServer({
  host = '127.0.0.1',
  port = 0,
  homeDir = blacksmithHome(),
  rootDir = defaultRepoRoot(),
  namespace = '',
  authToken = '',
  tokenFile = '',
  csrfToken = '',
  allowedOrigins = null,
  expectedOwner = '',
  cosigner = null,
  policyOpts = {},
} = {}) {
  const cleanHost = String(host || '127.0.0.1').trim();
  if (cleanHost !== '127.0.0.1') {
    throw new Error(`companion: refusing to bind to non-loopback host "${cleanHost}". Only 127.0.0.1 is permitted.`);
  }

  const resolvedBearer =
    String(authToken || '').trim() ||
    readTokenFileStrict(tokenFile || process.env.BLACKSMITH_COMPANION_TOKEN_FILE || '') ||
    randomBytes(32).toString('hex');
  const resolvedCsrf = String(csrfToken || '').trim() || randomBytes(24).toString('hex');
  const originList = Array.isArray(allowedOrigins) ? allowedOrigins.map((o) => String(o).trim()).filter(Boolean) : null;

  function buildStatusSnapshot() {
    const resolvedPolicyFile = resolve(homeDir, 'policy.json');
    const pOpts = { ...policyOpts, policyFile: resolvedPolicyFile, rootDir };
    let pol = null;
    try {
      pol = loadPolicy(pOpts);
    } catch {
      pol = null;
    }
    const breaker = getBreakerState({ homeDir });
    const sessStatus = sessionStatus(namespace);
    const localSessions = sessionListLocal(namespace).map((s) => ({
      address: s.address,
      targets: s.targets || [],
      selectors: s.selectors || [],
      validUntil: s.validUntil,
      epoch: s.epoch || 0,
    }));
    const globalBudget = getGlobalBudgetStatus({ homeDir, policy: pol });
    const telemetry = getMetricsSnapshot();
    const policy = policyStatus(pOpts);
    const tombstones = listTombstones({ homeDir });
    const pending = listApprovals({ status: 'pending', homeDir });

    return {
      ok: true,
      service: 'blacksmith-companion',
      ts: Date.now(),
      breaker,
      sessions: {
        ...sessStatus,
        count: localSessions.length,
        keys: localSessions,
      },
      globalBudget,
      telemetry: {
        policyDecisions: telemetry.policyDecisions,
        simulationOutcomes: telemetry.simulationOutcomes,
        breakerTrips: telemetry.breakerTrips,
        gasSpentWeiTotal: telemetry.gasSpentWeiTotal,
        relayerGasWeiTotal: telemetry.relayerGasWeiTotal,
      },
      policy,
      tombstones: {
        ok: tombstones.ok,
        recordsCount: tombstones.count,
        revokedKeysCount: Array.isArray(tombstones.keys) ? tombstones.keys.length : 0,
        globalEpoch: tombstones.globalEpoch,
        headHash: tombstones.headHash,
      },
      pendingApprovalsCount: pending.length,
      csrfToken: resolvedCsrf,
    };
  }

  const server = createServer(async (req, res) => {
    try {
      // 1. DNS-rebinding Host header guard.
      const hostHeader = String(req.headers.host || '').trim();
      if (!hostHeader || !LOOPBACK_HOST_RE.test(hostHeader)) {
        sendJson(res, 403, { error: 'Forbidden Host header (loopback only).' });
        return;
      }

      // 2. Origin and Sec-Fetch-Site CSRF guard.
      const origin = String(req.headers.origin || '').trim();
      if (origin && !isOriginAllowed(origin, originList)) {
        sendJson(res, 403, { error: `Forbidden Origin "${origin}".` });
        return;
      }
      const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
      if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
        sendJson(res, 403, { error: `Forbidden cross-site request (Sec-Fetch-Site: ${fetchSite}).` });
        return;
      }

      const url = new URL(req.url || '/', `http://${hostHeader}`);
      const method = String(req.method || 'GET').toUpperCase();
      const path = url.pathname;

      if (method === 'OPTIONS') {
        sendJson(res, 405, { error: 'CORS preflight not allowed on local companion server.' });
        return;
      }

      if (method === 'GET' && path === '/health') {
        sendJson(res, 200, { ok: true, service: 'blacksmith-companion', version: '1.0.0' });
        return;
      }

      // 3. Bearer token auth for all /api/* routes.
      const gotBearer = extractBearer(req);
      if (!safeEqual(resolvedBearer, gotBearer)) {
        sendJson(res, 401, { error: 'Unauthorized: missing or invalid Bearer token.' });
        return;
      }

      // 4. CSRF token guard on all mutating HTTP methods.
      if (method !== 'GET' && method !== 'HEAD') {
        const gotCsrf = String(req.headers['x-blacksmith-csrf'] || '').trim();
        if (!safeEqual(resolvedCsrf, gotCsrf)) {
          sendJson(res, 403, { error: 'Forbidden: missing or invalid X-Blacksmith-CSRF token.' });
          return;
        }
      }

      if (method === 'GET' && path === '/api/status') {
        sendJson(res, 200, buildStatusSnapshot());
        return;
      }

      if (method === 'GET' && path === '/api/attestation') {
        const bundle = generateSafetyAttestation({
          homeDir,
          rootDir,
          expectedOwner,
        });
        sendJson(res, 200, { ok: true, attestation: bundle });
        return;
      }

      if (method === 'GET' && path === '/api/approvals') {
        const statusFilter = url.searchParams.get('status') || '';
        const approvals = listApprovals({ status: statusFilter, homeDir });
        sendJson(res, 200, { ok: true, approvals });
        return;
      }

      const getMatch = /^\/api\/approvals\/([^/]+)$/.exec(path);
      if (method === 'GET' && getMatch) {
        const id = decodeURIComponent(getMatch[1]);
        const approval = getApproval(id, { homeDir });
        if (!approval) {
          sendJson(res, 404, { error: `Approval ${id} not found.` });
          return;
        }
        sendJson(res, 200, { ok: true, approval });
        return;
      }

      const actionMatch = /^\/api\/approvals\/([^/]+)\/(approve|deny)$/.exec(path);
      if (method === 'POST' && actionMatch) {
        const id = decodeURIComponent(actionMatch[1]);
        const action = actionMatch[2];
        const body = await readJsonBody(req);
        const summaryHash = String(body.summaryHash || body.summary_hash || '').trim();

        if (action === 'approve') {
          if (!summaryHash) {
            sendJson(res, 400, {
              error: 'WYSIWYS summaryHash is required to approve a pending UserOp.',
            });
            return;
          }
          try {
            const approved = await approveRequest(id, {
              approver: String(body.approver || ''),
              expectedOwner,
              expectedSummaryHash: summaryHash,
              signature: String(body.signature || ''),
              keystoreFile: String(body.keystoreFile || ''),
              passwordFile: String(body.passwordFile || ''),
              cosigner,
              note: String(body.note || ''),
              homeDir,
            });
            sendJson(res, 200, { ok: true, approval: approved });
          } catch (e) {
            const msg = (e && e.message) || String(e);
            const code = msg.includes('WYSIWYS_TAMPER')
              ? 409
              : msg.includes('not found')
                ? 404
                : 400;
            sendJson(res, code, { error: msg });
          }
          return;
        }

        // action === 'deny'
        const snap = getApproval(id, { homeDir });
        if (!snap) {
          sendJson(res, 404, { error: `Approval ${id} not found.` });
          return;
        }
        if (summaryHash) {
          try {
            verifyApprovalWysiwys(snap, { expectedSummaryHash: summaryHash });
          } catch (e) {
            sendJson(res, 409, { error: (e && e.message) || String(e) });
            return;
          }
        }
        const rejected = rejectRequest(id, {
          approver: String(body.approver || 'companion-operator'),
          note: String(body.note || ''),
          homeDir,
        });
        sendJson(res, 200, { ok: true, approval: rejected });
        return;
      }

      sendJson(res, 404, { error: `Not found: ${method} ${path}` });
    } catch (e) {
      const status = e && Number.isInteger(e.statusCode) ? e.statusCode : 500;
      sendJson(res, status, { error: (e && e.message) || 'Internal companion error' });
    }
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(Number(port), cleanHost, () => {
      server.removeListener('error', rejectListen);
      resolveListen();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : Number(port);
  const url = `http://${cleanHost}:${actualPort}`;

  const close = () =>
    new Promise((resolveClose) => {
      server.close(() => resolveClose());
    });

  return {
    host: cleanHost,
    port: actualPort,
    url,
    authToken: resolvedBearer,
    csrfToken: resolvedCsrf,
    server,
    close,
  };
}

const USAGE = `Usage: blacksmith-companion [options]

Start the local-only (127.0.0.1) Blacksmith Companion status & WYSIWYS approval HTTP server.

Options:
  --port <num>          Loopback TCP port (default: 8787)
  --home <dir>          Data directory (default: BLACKSMITH_HOME or ~/.blacksmith)
  --namespace <id>      Optional agent namespace
  --token-file <path>   Mode-0600 Bearer token file (or BLACKSMITH_COMPANION_TOKEN_FILE)
  --owner <0x...>       Expected owner address for approval verification
  -h, --help            Show this help
`;

export async function runCompanionCli(argv, io = {}) {
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const args = Array.isArray(argv) ? argv : [];
  if (args.includes('-h') || args.includes('--help')) {
    stdout(USAGE);
    return { exitCode: 0, help: true };
  }

  const opts = { port: 8787 };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--port' && args[i + 1]) opts.port = Number(args[++i]);
    else if (a === '--home' && args[i + 1]) opts.homeDir = resolve(args[++i]);
    else if (a === '--namespace' && args[i + 1]) opts.namespace = args[++i];
    else if (a === '--token-file' && args[i + 1]) opts.tokenFile = resolve(args[++i]);
    else if (a === '--owner' && args[i + 1]) opts.expectedOwner = args[++i];
  }

  opts.tokenFile ||= process.env.BLACKSMITH_COMPANION_TOKEN_FILE;
  if (!opts.tokenFile) throw new Error('companion: provide --token-file or BLACKSMITH_COMPANION_TOKEN_FILE.');
  const instance = await startCompanionServer(opts);
  stdout(
    JSON.stringify({
      event: 'companion_listening',
      url: instance.url,
      pid: process.pid,
      authMode: 'token-file',
    }) + '\n',
  );
  return { exitCode: 0, instance };
}

if (isEntrypoint(import.meta)) {
  runCompanionCli(process.argv.slice(2))
    .then(({ instance }) => {
      if (!instance) process.exit(0);
      const stop = () => instance.close().finally(() => process.exit(0));
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
    })
    .catch((e) => {
      process.stderr.write(((e && e.message) || String(e)) + '\n');
      process.exit(1);
    });
}
