import { existsSync, readFileSync, statSync } from 'node:fs';
import { createConnection } from 'node:net';
import { join } from 'node:path';
import { blacksmithHome } from '../policy.mjs';
import { activeNamespace } from '../namespace.mjs';
import { vsockRpcCall } from './vsock-transport.mjs';

const MAX_RESPONSE_BYTES = 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 60_000;
let nextId = 1;

export function signerdSocketPath() {
  const env = String(process.env.BLACKSMITH_SIGNERD_SOCK || '').trim();
  return env || join(blacksmithHome(), 'signerd.sock');
}

export function signerdVsockAddress() {
  return String(process.env.BLACKSMITH_SIGNERD_VSOCK || '').trim();
}

export function isSignerdConfigured() {
  return Boolean(String(process.env.BLACKSMITH_SIGNERD_SOCK || '').trim() || signerdVsockAddress());
}

export function shouldUseSignerd() {
  if (isSignerdConfigured()) return true;
  return existsSync(signerdSocketPath());
}

function readAuthToken(tokenFile) {
  const f = String(tokenFile || process.env.BLACKSMITH_SIGNERD_TOKEN_FILE || '').trim();
  if (!f) return '';
  if (!existsSync(f)) throw new Error(`BLACKSMITH_SIGNERD_TOKEN_FILE does not exist: ${f}`);
  if ((statSync(f).mode & 0o077) !== 0) {
    throw new Error('BLACKSMITH_SIGNERD_TOKEN_FILE must be mode 0600.');
  }
  return readFileSync(f, 'utf8').replace(/\n$/, '');
}

function jsonSafe(value) {
  if (typeof value === 'bigint') return '0x' + value.toString(16);
  if (Array.isArray(value)) return value.map(jsonSafe);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) out[k] = jsonSafe(v);
    }
    return out;
  }
  return value;
}

export function signerdCall(method, params = {}, opts = {}) {
  if (/^(session|userop|plan)\./.test(method) && params?.namespace == null && process.env.BLACKSMITH_NAMESPACE) {
    params = { ...params, namespace: activeNamespace() };
  }
  const timeoutMs = Number(opts.timeoutMs) || DEFAULT_TIMEOUT_MS;
  const useVsock = opts.vsock || (!opts.socketPath ? signerdVsockAddress() : '');
  const auth = useVsock ? opts.vsockToken : (opts.authToken !== undefined ? String(opts.authToken) : readAuthToken(opts.tokenFile));
  const id = nextId++;

  if (useVsock) {
    if (typeof auth !== 'string' || !auth.trim() || typeof opts.verifyServerQuote !== 'function' ||
        !/^0x[0-9a-f]{64}$/i.test(opts.expectedServerMeasurement)) {
      return Promise.reject(new Error('ATTESTATION_FAILED: dedicated token and pinned server identity verifier required.'));
    }
    const req = { jsonrpc: '2.0', id, method, params: jsonSafe(params) };
    if (auth) req.auth = auth;
    return vsockRpcCall({
      vsock: useVsock,
      bridgeHost: opts.vsockBridgeHost || '127.0.0.1',
      bridgePort: opts.vsockBridgePort != null ? opts.vsockBridgePort : null,
      socketFactory: opts.vsockSocketFactory || null,
      request: req,
      timeoutMs,
      clientQuote: opts.clientQuote || null,
      clientTeeType: opts.clientTeeType || 'nitro',
      clientMeasurement: opts.clientMeasurement || '',
      expectedServerTeeType: opts.expectedServerTeeType || '',
      expectedServerMeasurement: opts.expectedServerMeasurement || '',
      verifyServerQuote: opts.verifyServerQuote || null,
    });
  }

  const sockPath = opts.socketPath || signerdSocketPath();

  return new Promise((resolve, reject) => {
    let settled = false;
    let buf = '';
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.destroy();
      } catch {
      }
      if (err) reject(err);
      else resolve(val);
    };

    const sock = createConnection({ path: sockPath });
    const timer = setTimeout(() => {
      finish(new Error(`signerd request "${method}" timed out after ${timeoutMs}ms.`));
    }, timeoutMs);
    if (timer.unref) timer.unref();

    sock.on('error', (err) => {
      const code = err && err.code;
      if (code === 'ENOENT' || code === 'ECONNREFUSED') {
        finish(
          new Error(
            `signerd is unreachable at ${sockPath} (${code}). Start mcp/daemon/signerd.mjs or unset BLACKSMITH_SIGNERD_SOCK.`,
          ),
        );
        return;
      }
      finish(new Error(`signerd socket error: ${(err && err.message) || err}`));
    });

    sock.on('connect', () => {
      const req = { jsonrpc: '2.0', id, method, params: jsonSafe(params) };
      if (auth) req.auth = auth;
      sock.write(JSON.stringify(req) + '\n');
    });

    sock.setEncoding('utf8');
    sock.on('data', (chunk) => {
      buf += chunk;
      if (buf.length > MAX_RESPONSE_BYTES) {
        finish(new Error('signerd response exceeded max frame size.'));
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) return;
      const line = buf.slice(0, nl).trim();
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        finish(new Error('signerd returned invalid JSON.'));
        return;
      }
      if (msg.error) {
        const err = new Error(msg.error.message || 'signerd error');
        if (msg.error.code != null) err.code = msg.error.code;
        finish(err);
        return;
      }
      finish(null, msg.result);
    });

    sock.on('end', () => {
      if (!settled) finish(new Error('signerd closed connection before responding.'));
    });
  });
}
