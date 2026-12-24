import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

test('installed tarball loads MCP and runs the npm CLI through its bin link', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'blacksmith-install-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const run = (cmd, ...args) => execFileSync(cmd, args, { cwd, encoding: 'utf8', stdio: 'pipe' });
  run(process.execPath, fileURLToPath(new URL('../pack.mjs', import.meta.url)));
  const archive = readdirSync(cwd).find((name) => name.endsWith('.tgz'));
  run('npm', 'install', '--offline', '--ignore-scripts', '--no-audit', './' + archive);
  const tools = run(process.execPath, '--input-type=module', '-e',
    "import { TOOLS } from '@blacksmith-wallet/mcp'; console.log(TOOLS.length)");
  assert.equal(tools.trim(), '22');
  for (const args of [['blacksmith-mcp', 'init'], ['blacksmith-init']]) {
    assert.match(run('npm', 'exec', '--offline', '--', ...args, '--help'), /Usage: blacksmith-init/);
  }
});
