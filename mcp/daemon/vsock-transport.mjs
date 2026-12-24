/**
 * TEE `vsock` Enclave transport (`mcp/daemon/vsock-transport.mjs`).
 * Provides Nitro/SGX-style `cid:port` addressing, binary length-prefixed framing,
 * and mutual attestation quote verification hooks alongside Unix domain sockets.
 * Supports loopback/TCP-bridged vsock (matching AWS Nitro `vsock-proxy`) as well
 * as pluggable native AF_VSOCK or mocked stream factories. Zero npm dependencies.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createConnection, createServer } from 'node:net';
import { canonicalJson } from '../policy.mjs';

export const VMADDR_CID_HYPERVISOR = 0;
export const VMADDR_CID_LOCAL = 1;
export const VMADDR_CID_HOST = 2;
export const VMADDR_CID_ANY = 0xffffffff;

export const VSOCK_MAGIC = Buffer.from('BSVK', 'ascii');
export const VSOCK_PROTO_VERSION = 1;
export const VSOCK_HEADER_BYTES = 12;
export const MAX_VSOCK_FRAME_BYTES = 1024 * 1024;
export const ATTESTATION_QUOTE_DOMAIN = 'blacksmith-tee-quote-v1\n';

export const VSOCK_FRAME_TYPES = Object.freeze({
  HELLO: 0x01,
  HELLO_ACK: 0x02,
  RPC: 0x03,
  ERROR: 0x04,
});

const VALID_FRAME_TYPES = new Set(Object.values(VSOCK_FRAME_TYPES));
const HASH32_RE = /^0x[0-9a-f]{64}$/i;

function hashesEqual(a, b) {
  const sa = String(a || '').trim().toLowerCase();
  const sb = String(b || '').trim().toLowerCase();
  if (!HASH32_RE.test(sa) || !HASH32_RE.test(sb)) return false;
  return timingSafeEqual(Buffer.from(sa, 'utf8'), Buffer.from(sb, 'utf8'));
}

/**
 * Parse a `cid:port` or `vsock://cid:port` address specification.
 */
export function parseVsockAddress(spec) {
  if (spec && typeof spec === 'object' && spec.cid != null && spec.port != null) {
    return parseVsockAddress(`${spec.cid}:${spec.port}`);
  }
  const raw = String(spec || '')
    .trim()
    .replace(/^vsock:\/\//i, '');
  const m = /^(\d+):(\d+)$/.exec(raw);
  if (!m) {
    throw new Error(`vsock: invalid address "${spec}". Expected "cid:port" (e.g. "16:5005").`);
  }
  const cid = Number(m[1]);
  const port = Number(m[2]);
  if (!Number.isInteger(cid) || cid < 0 || cid > 0xffffffff) {
    throw new Error(`vsock: CID ${m[1]} out of uint32 range (0..4294967295).`);
  }
  if (!Number.isInteger(port) || port < 1 || port > 0xffffffff) {
    throw new Error(`vsock: port ${m[2]} out of uint32 range (1..4294967295).`);
  }
  return { cid, port, raw: `${cid}:${port}` };
}

/**
 * Encode a length-prefixed binary vsock frame:
 *   [4B magic "BSVK"][1B version][1B type][2B flags=0][4B payloadLen BE][payload UTF-8 JSON]
 */
export function encodeVsockFrame(type, payloadObj = {}) {
  if (!VALID_FRAME_TYPES.has(type)) {
    throw new Error(`vsock: unsupported frame type 0x${Number(type).toString(16)}.`);
  }
  const body = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  if (body.length > MAX_VSOCK_FRAME_BYTES) {
    throw new Error(`vsock: frame payload (${body.length} bytes) exceeds max ${MAX_VSOCK_FRAME_BYTES} bytes.`);
  }
  const header = Buffer.allocUnsafe(VSOCK_HEADER_BYTES);
  VSOCK_MAGIC.copy(header, 0);
  header.writeUInt8(VSOCK_PROTO_VERSION, 4);
  header.writeUInt8(type, 5);
  header.writeUInt16BE(0, 6);
  header.writeUInt32BE(body.length, 8);
  return Buffer.concat([header, body]);
}

/**
 * Incremental binary frame decoder handling arbitrary stream fragmentation.
 */
export function createVsockFrameDecoder(onFrame, onError) {
  let buf = Buffer.alloc(0);
  let failed = false;

  const fail = (err) => {
    if (failed) return;
    failed = true;
    buf = Buffer.alloc(0);
    if (typeof onError === 'function') onError(err);
  };

  return function push(chunk) {
    if (failed) return;
    const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    buf = buf.length === 0 ? part : Buffer.concat([buf, part]);

    while (buf.length >= VSOCK_HEADER_BYTES) {
      if (!buf.subarray(0, 4).equals(VSOCK_MAGIC)) {
        fail(new Error('vsock: invalid frame magic header.'));
        return;
      }
      const version = buf.readUInt8(4);
      if (version !== VSOCK_PROTO_VERSION) {
        fail(new Error(`vsock: unsupported protocol version ${version}.`));
        return;
      }
      const type = buf.readUInt8(5);
      if (!VALID_FRAME_TYPES.has(type)) {
        fail(new Error(`vsock: unknown frame type 0x${type.toString(16)}.`));
        return;
      }
      const len = buf.readUInt32BE(8);
      if (len > MAX_VSOCK_FRAME_BYTES) {
        fail(new Error(`vsock: frame length ${len} exceeds max ${MAX_VSOCK_FRAME_BYTES} bytes.`));
        return;
      }
      if (buf.length < VSOCK_HEADER_BYTES + len) {
        return;
      }
      const bodyBuf = buf.subarray(VSOCK_HEADER_BYTES, VSOCK_HEADER_BYTES + len);
      buf = buf.subarray(VSOCK_HEADER_BYTES + len);

      let payload;
      try {
        payload = JSON.parse(bodyBuf.toString('utf8'));
      } catch {
        fail(new Error('vsock: frame payload is not valid JSON.'));
        return;
      }
      onFrame({ version, type, payload });
    }
  };
}

/**
 * Build a deterministic canonical TEE attestation quote (Nitro PCR0 / SGX MRENCLAVE)
 * bound to a SHA-256 quoteHash.
 */
export function buildAttestationQuote({
  teeType = 'nitro',
  measurement = '',
  nonce = '',
  cid = 0,
  port = 0,
  extra = {},
  ts = Date.now(),
} = {}) {
  const cleanTee = String(teeType || 'nitro').trim().toLowerCase();
  const cleanMeasurement = String(measurement || '').trim().toLowerCase();
  if (!cleanMeasurement) {
    throw new Error('vsock: attestation quote requires a non-empty measurement (PCR0 or MRENCLAVE).');
  }
  const body = {
    version: 1,
    teeType: cleanTee,
    measurement: cleanMeasurement,
    nonce: String(nonce || '').trim(),
    cid: Number(cid || 0),
    port: Number(port || 0),
    ts: Number(ts),
    extra: extra && typeof extra === 'object' ? extra : {},
  };
  const quoteHash =
    '0x' + createHash('sha256').update(ATTESTATION_QUOTE_DOMAIN + canonicalJson(body), 'utf8').digest('hex');
  return {
    ...body,
    quoteHash,
  };
}

/**
 * Verify a TEE attestation quote's canonical integrity, expected TEE type, measurement,
 * freshness nonce, and optional custom cryptographic verifier hook (Nitro COSE / SGX DCAP).
 * Fails closed on any mismatch or hook rejection.
 */
export async function verifyAttestationQuote(
  quote,
  {
    expectedTeeType = '',
    expectedMeasurement = '',
    expectedNonce = '',
    verifyQuoteHook = null,
  } = {},
) {
  if (!quote || typeof quote !== 'object' || Array.isArray(quote)) {
    return { ok: false, error: 'ATTESTATION_FAILED: quote is missing or malformed.' };
  }
  if (Number(quote.version) !== 1) {
    return { ok: false, error: `ATTESTATION_FAILED: unsupported quote version ${quote.version}.` };
  }
  if (!quote.measurement || typeof quote.measurement !== 'string') {
    return { ok: false, error: 'ATTESTATION_FAILED: quote is missing measurement.' };
  }

  const body = {
    version: 1,
    teeType: String(quote.teeType || '').trim().toLowerCase(),
    measurement: String(quote.measurement || '').trim().toLowerCase(),
    nonce: String(quote.nonce || '').trim(),
    cid: Number(quote.cid || 0),
    port: Number(quote.port || 0),
    ts: Number(quote.ts || 0),
    extra: quote.extra && typeof quote.extra === 'object' ? quote.extra : {},
  };
  const computed =
    '0x' + createHash('sha256').update(ATTESTATION_QUOTE_DOMAIN + canonicalJson(body), 'utf8').digest('hex');
  if (!hashesEqual(quote.quoteHash, computed)) {
    return { ok: false, error: 'ATTESTATION_FAILED: quoteHash mismatch (quote tampered).' };
  }

  if (expectedTeeType && body.teeType !== String(expectedTeeType).trim().toLowerCase()) {
    return {
      ok: false,
      error: `ATTESTATION_FAILED: teeType "${body.teeType}" does not match expected "${expectedTeeType}".`,
    };
  }
  if (expectedMeasurement && body.measurement !== String(expectedMeasurement).trim().toLowerCase()) {
    return {
      ok: false,
      error: `ATTESTATION_FAILED: measurement "${body.measurement}" does not match expected "${expectedMeasurement}".`,
    };
  }
  if (expectedNonce && body.nonce !== String(expectedNonce).trim()) {
    return {
      ok: false,
      error: 'ATTESTATION_FAILED: quote nonce does not match handshake challenge.',
    };
  }

  if (typeof verifyQuoteHook === 'function') {
    try {
      const hookRes = await verifyQuoteHook(quote);
      if (hookRes !== true && typeof hookRes?.ok !== 'boolean') {
        return { ok: false, error: 'ATTESTATION_FAILED: quote verification hook rejected quote.' };
      }
      if (hookRes && typeof hookRes === 'object' && hookRes.ok === false) {
        return {
          ok: false,
          error: hookRes.error || 'ATTESTATION_FAILED: quote verification hook rejected quote.',
        };
      }
    } catch (e) {
      return {
        ok: false,
        error: `ATTESTATION_FAILED: ${(e && e.message) || String(e)}`,
      };
    }
  }

  return { ok: true, quoteHash: computed, teeType: body.teeType, measurement: body.measurement, error: '' };
}

function defaultBridgePort(vsockPort) {
  return vsockPort <= 65535 ? vsockPort : 0;
}

/**
 * Create a vsock-framed RPC server with mutual attestation quote handshake.
 * Uses a loopback TCP bridge by default (127.0.0.1) or an injected `serverFactory`
 * for native AF_VSOCK / in-memory enclave testing.
 */
export async function createVsockServer({
  vsock,
  bridgeHost = '127.0.0.1',
  bridgePort = null,
  serverFactory = null,
  teeType = 'nitro',
  measurement = '0x' + '11'.repeat(32),
  requireClientQuote = false,
  expectedClientMeasurement = '',
  verifyClientQuote = null,
  buildServerQuote = null,
  onRpc,
} = {}) {
  const addr = parseVsockAddress(vsock);
  if (typeof onRpc !== 'function') {
    throw new Error('vsock: onRpc handler function is required.');
  }
  if (!requireClientQuote || !HASH32_RE.test(expectedClientMeasurement) || typeof verifyClientQuote !== 'function') {
    throw new Error('vsock: require a pinned client identity and verification hook.');
  }
  const cleanHost = String(bridgeHost || '127.0.0.1').trim();
  if (!serverFactory && cleanHost !== '127.0.0.1') {
    throw new Error(`vsock: loopback bridge only permits 127.0.0.1, got "${cleanHost}".`);
  }

  const sockets = new Set();

  function attachSocket(socket) {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));

    let handshaking = false;
    let attested = false;
    let peerQuote = null;

    const sendFrame = (type, payload) => {
      if (!socket.destroyed) {
        socket.write(encodeVsockFrame(type, payload));
      }
    };

    const failAndClose = (message, code = -32001) => {
      sendFrame(VSOCK_FRAME_TYPES.ERROR, { code, message });
      try {
        socket.end();
      } catch {
      }
    };

    const decode = createVsockFrameDecoder(
      (frame) => {
        if (!attested) {
          if (handshaking || frame.type !== VSOCK_FRAME_TYPES.HELLO) {
            failAndClose('ATTESTATION_FAILED: expected HELLO handshake frame before RPC.');
            return;
          }
          handshaking = true;
          const hello = frame.payload || {};
          const nonce = String(hello.nonce || '').trim();
          if (!/^[0-9a-f]{32}$/i.test(nonce)) {
            failAndClose('ATTESTATION_FAILED: missing handshake nonce.');
            return;
          }
          const clientQuote = hello.clientQuote || null;

          Promise.resolve()
            .then(async () => {
              if (requireClientQuote || clientQuote) {
                const check = await verifyAttestationQuote(clientQuote, {
                  expectedMeasurement: expectedClientMeasurement,
                  expectedNonce: nonce,
                  verifyQuoteHook: verifyClientQuote,
                });
                if (!check.ok) {
                  failAndClose(check.error);
                  return;
                }
                peerQuote = clientQuote;
              }
              const serverQuote =
                typeof buildServerQuote === 'function'
                  ? await buildServerQuote({ cid: addr.cid, port: addr.port, nonce, clientQuote })
                  : buildAttestationQuote({
                      teeType,
                      measurement,
                      nonce,
                      cid: addr.cid,
                      port: addr.port,
                    });
              attested = true;
              sendFrame(VSOCK_FRAME_TYPES.HELLO_ACK, {
                accepted: true,
                cid: addr.cid,
                port: addr.port,
                serverQuote,
              });
            })
            .catch((e) => failAndClose((e && e.message) || 'ATTESTATION_FAILED: handshake error'));
          return;
        }

        if (frame.type !== VSOCK_FRAME_TYPES.RPC) {
          failAndClose(`vsock: unexpected frame type 0x${frame.type.toString(16)} after handshake.`, -32600);
          return;
        }

        Promise.resolve(onRpc(frame.payload, { peerQuote, vsock: addr }))
          .then((response) => {
            sendFrame(VSOCK_FRAME_TYPES.RPC, response);
          })
          .catch((e) => {
            const id = frame.payload && frame.payload.id !== undefined ? frame.payload.id : null;
            const code = e && typeof e.code === 'number' ? e.code : -32000;
            sendFrame(VSOCK_FRAME_TYPES.RPC, {
              jsonrpc: '2.0',
              id,
              error: { code, message: (e && e.message) || 'signerd vsock error' },
            });
          });
      },
      (err) => {
        failAndClose((err && err.message) || 'vsock frame decode error', -32700);
      },
    );

    socket.on('data', decode);
  }

  let server;
  let actualBridgePort = null;

  if (typeof serverFactory === 'function') {
    server = await serverFactory(addr, attachSocket);
  } else {
    server = createServer(attachSocket);
    const listenPort = bridgePort != null ? Number(bridgePort) : defaultBridgePort(addr.port);
    await new Promise((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      server.listen(listenPort, cleanHost, () => {
        server.removeListener('error', rejectListen);
        resolveListen();
      });
    });
    const info = server.address();
    actualBridgePort = typeof info === 'object' && info ? info.port : listenPort;
  }

  let closed = false;
  const close = () =>
    new Promise((resolveClose) => {
      if (closed) {
        resolveClose();
        return;
      }
      closed = true;
      for (const s of sockets) {
        try {
          s.destroy();
        } catch {
        }
      }
      if (server && typeof server.close === 'function') {
        server.close(() => resolveClose());
      } else {
        resolveClose();
      }
    });

  return {
    cid: addr.cid,
    port: addr.port,
    address: addr.raw,
    bridgeHost: serverFactory ? '' : cleanHost,
    bridgePort: actualBridgePort,
    server,
    close,
  };
}

/**
 * Perform a single JSON-RPC call over a vsock-framed transport with mutual
 * attestation quote verification.
 */
export async function vsockRpcCall({
  vsock,
  bridgeHost = '127.0.0.1',
  bridgePort = null,
  socketFactory = null,
  request,
  timeoutMs = 60_000,
  clientQuote = null,
  clientTeeType = 'nitro',
  clientMeasurement = '',
  expectedServerTeeType = '',
  expectedServerMeasurement = '',
  verifyServerQuote = null,
} = {}) {
  const addr = parseVsockAddress(vsock);
  const nonce = randomBytes(16).toString('hex');
  const resolvedClientQuote =
    (typeof clientQuote === 'function' ? await clientQuote({ nonce, cid: VMADDR_CID_HOST, port: addr.port }) : clientQuote) ||
    (clientMeasurement
      ? buildAttestationQuote({
          teeType: clientTeeType,
          measurement: clientMeasurement,
          nonce,
          cid: VMADDR_CID_HOST,
          port: addr.port,
        })
      : null);

  return new Promise((resolveCall, rejectCall) => {
    let settled = false;
    let attested = false;

    const sock =
      typeof socketFactory === 'function'
        ? socketFactory(addr)
        : createConnection({
            host: String(bridgeHost || '127.0.0.1').trim(),
            port: bridgePort != null ? Number(bridgePort) : addr.port,
          });

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.destroy();
      } catch {
      }
      if (err) rejectCall(err);
      else resolveCall(val);
    };

    const timer = setTimeout(() => {
      finish(new Error(`vsock request timed out after ${timeoutMs}ms (${addr.raw}).`));
    }, Number(timeoutMs) || 60_000);
    if (timer.unref) timer.unref();

    const decode = createVsockFrameDecoder(
      (frame) => {
        if (frame.type === VSOCK_FRAME_TYPES.ERROR) {
          const msg = (frame.payload && frame.payload.message) || 'vsock transport error';
          const err = new Error(msg);
          if (frame.payload && frame.payload.code != null) err.code = frame.payload.code;
          finish(err);
          return;
        }

        if (!attested) {
          if (frame.type !== VSOCK_FRAME_TYPES.HELLO_ACK) {
            finish(new Error('ATTESTATION_FAILED: expected HELLO_ACK frame from enclave.'));
            return;
          }
          const ack = frame.payload || {};
          verifyAttestationQuote(ack.serverQuote, {
            expectedTeeType: expectedServerTeeType,
            expectedMeasurement: expectedServerMeasurement,
            expectedNonce: nonce,
            verifyQuoteHook: verifyServerQuote,
          })
            .then((check) => {
              if (!check.ok) {
                finish(new Error(check.error));
                return;
              }
              attested = true;
              sock.write(encodeVsockFrame(VSOCK_FRAME_TYPES.RPC, request));
            })
            .catch((e) => finish(e));
          return;
        }

        if (frame.type !== VSOCK_FRAME_TYPES.RPC) {
          finish(new Error(`vsock: unexpected response frame type 0x${frame.type.toString(16)}.`));
          return;
        }
        const msg = frame.payload;
        if (msg && msg.error) {
          const err = new Error(msg.error.message || 'signerd error');
          if (msg.error.code != null) err.code = msg.error.code;
          finish(err);
          return;
        }
        finish(null, msg ? msg.result : undefined);
      },
      (err) => finish(err),
    );

    sock.on('error', (err) => {
      finish(new Error(`vsock transport error (${addr.raw}): ${(err && err.message) || err}`));
    });

    const sendHello = () => {
      sock.write(
        encodeVsockFrame(VSOCK_FRAME_TYPES.HELLO, {
          cid: addr.cid,
          port: addr.port,
          nonce,
          ...(resolvedClientQuote ? { clientQuote: resolvedClientQuote } : {}),
        }),
      );
    };

    if (typeof socketFactory === 'function') {
      queueMicrotask(() => {
        if (!settled) sendHello();
      });
    } else {
      sock.on('connect', sendHello);
    }

    sock.on('data', decode);
    sock.on('end', () => {
      if (!settled) finish(new Error('vsock enclave closed connection before responding.'));
    });
  });
}
