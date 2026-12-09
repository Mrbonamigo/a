import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const port = Number(process.env.AIPC_R002_PORT || 4178);
const routes = new Map([
  ['/', path.join(here, 'index.html')],
  ['/app.js', path.join(here, 'app.js')],
  ['/styles.css', path.join(here, 'styles.css')],
  ['/concepts.json', path.join(root, 'content', 'concepts.json')],
  ['/questions.json', path.join(root, 'deliverables', 'D02_FOUNDER_QUESTION_BANK.json')]
]);
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8' };

const server = http.createServer((request, response) => {
  const requestUrl = new URL(request.url, `http://127.0.0.1:${port}`);
  const file = routes.get(requestUrl.pathname);
  if (!file || !fs.existsSync(file)) {
    response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    response.end('Not found');
    return;
  }
  response.writeHead(200, {
    'Content-Type': types[path.extname(file)] || 'application/octet-stream',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  fs.createReadStream(file).pipe(response);
});

server.listen(port, '127.0.0.1', () => {
  console.log(`AIPC R002 Founder Comprehension Lab: http://127.0.0.1:${port}`);
  console.log('Private local session. Press Ctrl+C to stop.');
});
