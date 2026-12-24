// Preserve workspace-relative imports in the published tarball.
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { discoverCriticalFiles } from './integrity.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const stage = mkdtempSync(join(tmpdir(), 'blacksmith-package-'));
try {
  const pkg = JSON.parse(readFileSync(join(root, 'mcp/package.json'), 'utf8'));
  for (const paths of [pkg.bin, pkg.exports]) {
    for (const [name, value] of Object.entries(paths)) paths[name] = './mcp/' + value.slice(2);
  }
  delete pkg.private;
  delete pkg.scripts;
  pkg.files = ['mcp', 'onchain-ui', 'pq-protocol', 'SKILL.md'];
  for (const file of [...discoverCriticalFiles(root), 'LICENSE', 'mcp/templates', 'mcp/policy.example.json']) {
    cpSync(join(root, file), join(stage, file), { recursive: true });
  }
  cpSync(join(root, 'mcp/README.md'), join(stage, 'README.md'));
  writeFileSync(join(stage, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
  execFileSync('npm', ['pack', '--pack-destination', process.cwd()], { cwd: stage, stdio: 'inherit' });
} finally {
  rmSync(stage, { recursive: true, force: true });
}
