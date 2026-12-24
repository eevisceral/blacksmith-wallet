import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// npm invokes bin entries via symlinks. Node 20 lacks import.meta.main.
export function isEntrypoint(meta) {
  if (typeof meta.main === 'boolean') return meta.main;
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(meta.url));
  } catch {
    return false;
  }
}
