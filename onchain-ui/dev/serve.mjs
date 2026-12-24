import { createServer } from 'node:http';
import { readFileSync, statSync } from 'node:fs';
import { extname, join, normalize, relative, resolve } from 'node:path';

export const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.md': 'text/markdown; charset=utf-8',
};

function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const p = server.address().port;
      resolve({ server, port: p, origin: `http://${host}:${p}` });
    });
  });
}

export function serveHtml(html, { port = 0, host = '127.0.0.1' } = {}) {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': MIME['.html'], 'cache-control': 'no-store' });
    res.end(html);
  });
  return listen(server, port, host);
}

const SCRIPT_ESCAPES = { '<': '\\u003c', '\u2028': '\\u2028', '\u2029': '\\u2029' };

export function scriptJson(value) {
  return JSON.stringify(value).replace(/[<\u2028\u2029]/g, (char) => SCRIPT_ESCAPES[char]);
}

export function serveUiRoot({
  uiRoot,
  port = 0,
  host = '127.0.0.1',
  patchIndexHtml,
  extraRoutes,
} = {}) {
  const server = createServer((req, res) => {
    let url;
    let rel;
    try {
      url = new URL(req.url || '/', `http://${host}`);
      rel = decodeURIComponent(url.pathname);
      if (rel.includes('\0')) throw new Error('NUL in path');
    } catch {
      res.writeHead(400, { 'cache-control': 'no-store' }).end();
      return;
    }

    try {
      if (extraRoutes?.(req, res, url)) return;
      if (rel === '/') rel = '/index.html';
      const skill = rel === '/SKILL.md';
      const root = /^\/pq-protocol\/[a-z-]+\.mjs$/.test(rel) ? resolve(uiRoot, '..') : uiRoot;
      if (rel === '/onchain-ui/keccak.mjs') rel = '/keccak.mjs';
      const file = skill ? resolve(uiRoot, '..', 'SKILL.md') : normalize(join(root, rel));
      if ((!skill && relative(root, file).startsWith('..')) ||
          !statSync(file, { throwIfNoEntry: false })?.isFile()) {
        res.writeHead(404, { 'cache-control': 'no-store' }).end();
        return;
      }
      let body = readFileSync(file);
      if ((rel === '/index.html' || rel === '/dist/index.html') && patchIndexHtml) {
        body = Buffer.from(patchIndexHtml(body.toString('utf8')));
      }
      res.writeHead(200, {
        'content-type': MIME[extname(file)] || 'application/octet-stream',
        'cache-control': 'no-store',
      });
      res.end(body);
    } catch (error) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      const status = error.code === 'ENOENT' || error.code === 'ENOTDIR' ? 404 : 500;
      res.writeHead(status, { 'cache-control': 'no-store' }).end();
    }
  });
  return listen(server, port, host);
}
