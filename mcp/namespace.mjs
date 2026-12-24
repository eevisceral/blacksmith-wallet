/**
 * Multi-agent sub-treasury delegation namespace helpers.
 * Isolates per-agent session keys, rolling spend ledgers, rate limits, and audit attribution
 * while enforcing parent treasury ceilings. Zero npm dependencies.
 */
import { join } from 'node:path';

const NAMESPACE_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export function normalizeNamespace(raw) {
  if (raw == null) return '';
  const s = String(raw).trim().toLowerCase();
  if (!s || s === 'default') return '';
  if (!NAMESPACE_RE.test(s)) {
    throw new Error(
      `Invalid agent namespace "${raw}". Use 1-64 lowercase alphanumeric, hyphen, or underscore characters.`,
    );
  }
  return s;
}

export function activeNamespace(explicit) {
  if (explicit !== undefined && explicit !== null) return normalizeNamespace(explicit);
  return normalizeNamespace(process.env.BLACKSMITH_NAMESPACE || '');
}

export function namespaceDir(homeDir, ns) {
  const clean = normalizeNamespace(ns);
  return clean ? join(homeDir, 'namespaces', clean) : homeDir;
}
