import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkDist, checkRecords, liveGap, publishedFromSol } from './pin-check.mjs';
import { ACCOUNT_FACTORY } from '../kernel.mjs';
import { tmpdir } from 'node:os';
import { promisify } from 'node:util';
import { syncPins } from './sync-pins.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '../..');

test('Deploy pins match dist keccak and kernel factory', () => {
  const pin = checkRecords();
  const dist = checkDist(pin);
  assert.ok(dist.chunks >= 1 && dist.chunks <= 16);
  assert.equal(dist.bytes, readFileSync(join(root, 'onchain-ui/dist/index.html')).length);
  assert.equal(pin.factory.toLowerCase(), ACCOUNT_FACTORY.toLowerCase());
  assert.equal(
    publishedFromSol(readFileSync(join(root, 'onchain-ui/contracts/script/Deploy.s.sol'), 'utf8')).keccak,
    dist.keccak,
  );
});

test('live pin fails when the host has no code', () => {
  assert.deepEqual(liveGap([{ id: 1, factoryOn: true, hostOn: false }]), [1]);
  assert.deepEqual(liveGap([{ id: 1, factoryOn: true, hostOn: true }, { id: 8453, factoryOn: true, hostOn: true }]), []);
});

test('live pin diagnostics do not print the configured RPC credentials', async (t) => {
  const pin = checkRecords();
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const { id, params } = JSON.parse(body);
    const result = params[0].toLowerCase() === pin.host.toLowerCase() ? '0x' : '0x01';
    res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
  });
  t.after(() => server.close());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const rpc = `http://127.0.0.1:${server.address().port}/private-path?key=private-query`;
  await assert.rejects(
    promisify(execFile)(process.execPath, [join(root, 'onchain-ui/dev/pin-check.mjs'), '--live'], {
      env: { ...process.env, ETH_RPC: rpc, BASE_RPC: rpc },
    }),
    (error) => {
      assert.equal(error.code, 1);
      assert.match(error.stdout, /host empty 127\.0\.0\.1/);
      assert.doesNotMatch(error.stdout + error.stderr, /private-path|private-query/);
      return true;
    },
  );
});

test('pin checks do not rebuild or rewrite a missing freeze', (t) => {
  const repoRoot = mkdtempSync(join(tmpdir(), 'pin-readonly-'));
  t.after(() => rmSync(repoRoot, { recursive: true, force: true }));
  mkdirSync(join(repoRoot, 'onchain-ui'));
  const marker = join(repoRoot, 'build-ran');
  writeFileSync(join(repoRoot, 'onchain-ui/build.mjs'),
    "import { writeFileSync } from 'node:fs'; writeFileSync('build-ran', 'yes');");
  assert.throws(() => syncPins({ repoRoot, check: true }), /missing freeze dist/);
  assert.equal(existsSync(marker), false);
  assert.throws(() => syncPins({ repoRoot, check: true, build: true }), /--check.*--build/);
  assert.equal(existsSync(marker), false);
});
