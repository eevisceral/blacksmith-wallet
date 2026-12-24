import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { serveUiRoot } from './serve.mjs';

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
