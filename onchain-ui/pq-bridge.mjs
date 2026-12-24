/**
 * Browser <-> Trusted Local Signer handoff + Offline file fallback (W08/W10).
 * Zero PQ private keys or seeds ever enter the browser.
 */

import { TRANSPORT_LIMITS } from '../pq-protocol/constants.mjs';
import { exceedsTransportLimit, validateSignedEnvelope, validateUnsignedIntent } from '../pq-protocol/journal.mjs';

export const DEFAULT_SIGNER_URL = 'http://127.0.0.1:47919';

export function normalizeLocalSignerUrl(raw) {
  const s = String(raw || DEFAULT_SIGNER_URL).trim().replace(/\/+$/, '');
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error('Enter a valid localhost signer URL (e.g. http://127.0.0.1:47919).');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('Signer URL must use http:// or https://.');
  }
  if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost' && u.hostname !== '[::1]') {
    throw new Error('Signer daemon handoff is restricted to localhost (127.0.0.1 / localhost) only.');
  }
  return u.origin;
}

export function makeCorrelationId() {
  const bytes = new Uint8Array(16);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function pingSignerDaemon(rawUrl = DEFAULT_SIGNER_URL, opts = {}) {
  const origin = normalizeLocalSignerUrl(rawUrl);
  const timeoutMs = typeof opts === 'number' ? opts : (opts.timeoutMs ?? 3000);
  const bearerToken = typeof opts === 'object' && opts.bearerToken ? String(opts.bearerToken).trim() : '';
  const headers = bearerToken ? { Authorization: `Bearer ${bearerToken}` } : {};
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${origin}/v1/health`, { method: 'GET', headers, signal: ctrl.signal });
    if (!res.ok) return { ok: false, origin, status: res.status };
    const data = await res.json().catch(() => ({}));
    return { ok: true, origin, version: data.protocol || data.version || 'unknown' };
  } catch {
    return { ok: false, origin, reason: ctrl.signal.aborted ? 'timeout' : 'network' };
  } finally {
    clearTimeout(timer);
  }
}

export async function handoffToSignerDaemon(
  rawUrl,
  intent,
  { bearerToken = '', timeoutMs = 120000 } = {}
) {
  const origin = normalizeLocalSignerUrl(rawUrl);
  const token = String(bearerToken || '').trim();
  if (!token) {
    throw new Error('Enter the session Bearer token printed by blacksmith-signer daemon.');
  }
  validateUnsignedIntent(intent);
  const correlationId = makeCorrelationId();
  const expiresAt = Math.floor(Date.now() / 1000) + 180;
  const body = JSON.stringify({ correlationId, expiresAt, intent });
  if (exceedsTransportLimit(body, TRANSPORT_LIMITS.UNSIGNED_INTENT_MAX_BYTES)) {
    throw new Error('Handoff request exceeds transport size cap.');
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    let res;
    try {
      res = await fetch(`${origin}/v1/sign`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body,
        signal: ctrl.signal,
      });
    } catch {
      if (ctrl.signal.aborted) {
        throw new Error('Signer request timed out waiting for approval in blacksmith-signer daemon.');
      }
      throw new Error(
        `Local signer daemon is not reachable at ${origin}. Start blacksmith-signer daemon or use Offline File export.`
      );
    }
    const text = await res.text();
    if (!res.ok) {
      if (res.status === 401) {
        throw new Error(
          'Signer rejected Bearer token (401 Unauthorized). Copy the current session token printed by blacksmith-signer daemon.'
        );
      }
      if (res.status === 403) {
        let code = '';
        try {
          code = JSON.parse(text).code || '';
        } catch {}
        if (code === 'USER_REJECTED') {
          throw new Error('Signing was declined in blacksmith-signer daemon.');
        }
        throw new Error(
          'Signer rejected browser origin (403 Forbidden). Start blacksmith-signer daemon with --origin matching this page.'
        );
      }
      throw new Error(`Signer rejected request (${res.status}): ${text.slice(0, 160)}`);
    }
    if (exceedsTransportLimit(text, TRANSPORT_LIMITS.SIGNED_ENVELOPE_MAX_BYTES)) {
      throw new Error('Signer response exceeds transport size cap.');
    }
    let resp;
    try {
      resp = JSON.parse(text);
    } catch {
      throw new Error('Local signer returned invalid JSON.');
    }
    if (resp.correlationId !== correlationId) {
      throw new Error('Signer correlationId mismatch — refusing response.');
    }
    return validateSignedEnvelope(resp.envelope || resp);
  } finally {
    clearTimeout(timer);
  }
}

export function parseSignedEnvelopeText(text) {
  if (typeof text !== 'string' || !text.trim()) {
    throw new Error('Paste or import a SignedEnvelope JSON payload.');
  }
  if (exceedsTransportLimit(text, TRANSPORT_LIMITS.SIGNED_ENVELOPE_MAX_BYTES)) {
    throw new Error('SignedEnvelope JSON exceeds 96 KB transport limit.');
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('SignedEnvelope is not valid JSON.');
  }
  return validateSignedEnvelope(parsed.envelope || parsed);
}

export function downloadJsonFile(obj, filename) {
  const blob = new Blob([JSON.stringify(obj, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
