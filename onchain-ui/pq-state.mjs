/**
 * Browser-side PQ Protected Account state & lifecycle journal (W08).
 * Stores ONLY public descriptors, last verified checkpoints, and operation lifecycle entries.
 * Never stores PQ private keys, seeds, or passphrases.
 */

const LS_PQ_PREFS = 'v1w-pq-prefs-v1';
const LS_PQ_JOURNAL = 'v1w-pq-journal-v1-';
const MAX_JOURNAL = 64;

export function readJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    const v = JSON.parse(raw);
    return v && typeof v === 'object' ? v : fallback;
  } catch {
    return fallback;
  }
}

export function writeJson(key, val) {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch {}
}

export function removeKey(key) {
  try {
    localStorage.removeItem(key);
  } catch {}
}

export function loadPqPrefs() {
  return {
    vault: '',
    factory: '',
    expectedCodeHash: '',
    beaconUrl: '',
    signerUrl: 'http://127.0.0.1:47919',
    priorFinalized: null,
    ...readJson(LS_PQ_PREFS, {}),
  };
}

export function savePqPrefs(patch) {
  const next = { ...loadPqPrefs(), ...patch };
  writeJson(LS_PQ_PREFS, next);
  return next;
}

export function loadPqJournal(vault) {
  if (!vault) return [];
  const raw = readJson(LS_PQ_JOURNAL + vault.toLowerCase(), []);
  return Array.isArray(raw) ? raw : [];
}

export function upsertPqJournalEntry(vault, entry) {
  if (!vault || !entry || !entry.id) return [];
  const list = loadPqJournal(vault);
  const idx = list.findIndex((x) => x.id === entry.id);
  const merged = {
    ...(idx >= 0 ? list[idx] : {}),
    ...entry,
    updatedAt: Math.floor(Date.now() / 1000),
  };
  if (idx >= 0) list[idx] = merged;
  else list.unshift(merged);
  const trimmed = list.slice(0, MAX_JOURNAL);
  writeJson(LS_PQ_JOURNAL + vault.toLowerCase(), trimmed);
  return trimmed;
}
