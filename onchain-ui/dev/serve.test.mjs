import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scriptJson, serveUiRoot } from './serve.mjs';

test('fork bootstrap JSON keeps script delimiters and line separators out of the markup', () => {
  const value = { tokens: ['</script>', '\u2028\u2029'] };
  const encoded = scriptJson(value);
  assert.doesNotMatch(encoded, /[<\u2028\u2029]/);
  assert.deepEqual(JSON.parse(encoded), value);
});

test('development UI continues serving after malformed paths and directories', async (t) => {
  const uiRoot = fileURLToPath(new URL('..', import.meta.url));
  const { server, port } = await serveUiRoot({ uiRoot });
  t.after(() => server.close());
  const status = (path) => new Promise((resolve, reject) => {
    request({ host: '127.0.0.1', port, path }, (res) => {
      res.resume();
      resolve(res.statusCode);
    }).on('error', reject).end();
  });

  assert.equal(await status('/%ZZ'), 400);
  assert.equal(await status('/%00'), 400);
  assert.equal(await status('/dev/'), 404);
  assert.equal(await status('/index.html/extra'), 404);
  assert.equal(await status('/index.html'), 200);
  assert.equal(await status('/SKILL.md'), 200);
});

test('fork runner refuses a port already owned by another process', async (t) => {
  let connections = 0;
  const server = createServer((socket) => {
    connections++;
    socket.destroy();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const child = spawn(process.execPath, [fileURLToPath(new URL('./run.mjs', import.meta.url))], {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, FORK_PORT: String(server.address().port) },
  });
  let output = '';
  child.stderr.setEncoding('utf8').on('data', (chunk) => { output += chunk; });
  const [status] = await once(child, 'close');
  assert.equal(status, 1);
  assert.match(output, /Fork port \d+ is occupied/);
  assert.equal(connections, 1);
});
test('local UI serves sibling protocol imports and their shared keccak dependency', async (t) => {
  const uiRoot = fileURLToPath(new URL('../', import.meta.url));
  const { server, origin } = await serveUiRoot({ uiRoot });
  t.after(() => server.close());
  for (const path of ['constants', 'codec', 'abi', 'manifest', 'evidence', 'journal', '../onchain-ui/keccak']) {
    const res = await fetch(origin + '/pq-protocol/' + path + '.mjs');
    assert.equal(res.status, 200, path);
    assert.match(res.headers.get('content-type'), /javascript/);
    await res.text();
  }
  assert.equal((await fetch(origin + '/pq-protocol/test/codec.test.mjs')).status, 404);
});
