import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const root = resolve(process.env.AIPC_WEB_ROOT ?? '.artifacts/command-center-v2');
const port = Number(process.env.AIPC_WEB_PORT ?? '4020');
const fallback = join(root, 'command-center-app.html');

function contentType(path) {
  if (path.endsWith('.html')) return 'text/html; charset=utf-8';
  if (path.endsWith('.json')) return 'application/json; charset=utf-8';
  if (path.endsWith('.md')) return 'text/markdown; charset=utf-8';
  return 'text/plain; charset=utf-8';
}

createServer((req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  const requested = url.pathname === '/' ? fallback : join(root, url.pathname.replace(/^\/+/, ''));
  const file = existsSync(requested) ? requested : fallback;
  if (!existsSync(file)) {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Command Center artifact not found', root }));
    return;
  }
  res.writeHead(200, { 'content-type': contentType(file), 'x-aipc-web': 'command-center-static' });
  res.end(readFileSync(file));
}).listen(port, () => {
  console.log(`AIPC Command Center static review server listening on http://127.0.0.1:${port}`);
});
