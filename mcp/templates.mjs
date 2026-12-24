/**
 * Curated Policy Engine v2 template loader and validator.
 * Every template is verified strictly against parsePolicyDocument (mcp/policy-schema.mjs).
 * Zero npm dependencies.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parsePolicyDocument } from './policy-schema.mjs';

const TEMPLATES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'templates');

const TEMPLATE_CATALOG = Object.freeze([
  {
    id: 'read-only-observer',
    name: 'Read-Only Observer',
    description: 'Zero-spend policy for auditing, balance checks, and dry-run drafting only.',
    recommendedProfile: 'read-only',
  },
  {
    id: 'gas-only-relayer',
    name: 'Gas-Only Relayer',
    description: 'Tight ETH-only gas/refill budget with strict gas ceilings and rate limits.',
    recommendedProfile: 'session-agent',
  },
  {
    id: 'treasury-dca',
    name: 'Treasury DCA',
    description: 'Periodic ETH/USDC transfers with 1h/24h/7d rolling windows and HITL escalation.',
    recommendedProfile: 'session-agent',
  },
  {
    id: 'defi-allowlist',
    name: 'DeFi Allowlist',
    description: 'Pinned ERC-20 transfer/approve selector rules, portfolio-% caps, and intent binding.',
    recommendedProfile: 'session-agent',
  },
]);

export const TEMPLATE_NAMES = Object.freeze(TEMPLATE_CATALOG.map((t) => t.id));

export function listTemplates() {
  return TEMPLATE_CATALOG.map((t) => ({
    ...t,
    file: join(TEMPLATES_DIR, `${t.id}.json`),
  }));
}

export function templateFilePath(id) {
  const clean = String(id || '').trim().toLowerCase();
  const entry = TEMPLATE_CATALOG.find((t) => t.id === clean);
  if (!entry) {
    throw new Error(`Unknown policy template "${id}". Available: ${TEMPLATE_NAMES.join(', ')}.`);
  }
  return join(TEMPLATES_DIR, `${entry.id}.json`);
}

/**
 * Load a curated policy template, apply optional overrides, and validate strictly
 * against Policy Engine v2 schema (parsePolicyDocument).
 */
export function loadTemplate(id, overrides = {}) {
  const file = templateFilePath(id);
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  const merged = { ...raw };

  if (overrides && typeof overrides === 'object') {
    if (overrides.allow_recipients !== undefined) {
      if (!Array.isArray(overrides.allow_recipients)) throw new Error('allow_recipients must be an array.');
      merged.allow_recipients = overrides.allow_recipients;
    }
    if (overrides.max_native_wei != null && overrides.max_native_wei !== '') {
      merged.max_native_wei = String(overrides.max_native_wei);
    }
    for (const flag of ['require_signed_policy', 'require_dry_run_first']) {
      if (overrides[flag] === undefined) continue;
      if (typeof overrides[flag] !== 'boolean') throw new Error(`${flag} must be a boolean.`);
      merged[flag] = overrides[flag];
    }
    if (overrides.windows && typeof overrides.windows === 'object') {
      merged.windows = overrides.windows;
    }
    if (overrides.global_budget && typeof overrides.global_budget === 'object') {
      merged.global_budget = overrides.global_budget;
    }
    if (overrides.namespaces && typeof overrides.namespaces === 'object') {
      merged.namespaces = overrides.namespaces;
    }
  }

  const parsed = parsePolicyDocument(merged);
  return {
    id: String(id).trim().toLowerCase(),
    file,
    raw: merged,
    parsed,
  };
}

export function validateAllTemplates() {
  return TEMPLATE_CATALOG.map((entry) => {
    const loaded = loadTemplate(entry.id);
    return {
      id: entry.id,
      version: loaded.parsed.version,
      valid: true,
      file: loaded.file,
    };
  });
}
