import { createServer } from 'http';
import { loadCompiledPolicyFromFile, createOperationalControlPlaneApi } from './control-plane-api';
import { ApiKeyEntry, ApiRole } from './middleware/auth';

const DEFAULT_POLICY = 'examples/agentic/mcp-tool-governance-v1.aipl';
const MAX_API_BODY_BYTES = 1_048_576;

export interface StartApiServerOptions {
  policyFile?: string;
  stage?: string;
  host?: string;
  port?: number;
  sessionSecret?: string;
  apiKeys?: Record<string, ApiKeyEntry>;
  approvalSecret?: string;
}

export function startApiServer(options: StartApiServerOptions = {}) {
  const policyFile = options.policyFile ?? process.env.AIPC_POLICY_FILE ?? DEFAULT_POLICY;
  const stage = options.stage ?? process.env.AIPC_STAGE ?? 'production';
  const host = options.host ?? process.env.AIPC_HOST ?? '127.0.0.1';
  const port = options.port ?? Number(process.env.AIPC_PORT ?? 4020);
  const sessionSecret = options.sessionSecret ?? process.env.AIPC_JWT_SECRET;
  const apiKeys = options.apiKeys ?? parseApiKeysEnv(process.env.AIPC_API_KEYS);
  const approvalSecret = options.approvalSecret ?? process.env.AIPC_APPROVAL_SECRET;

  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (!isLoopback && !sessionSecret && Object.keys(apiKeys).length === 0) {
    throw new Error('Refusing to bind non-loopback AIPC API server without AIPC_JWT_SECRET or AIPC_API_KEYS.');
  }

  const loaded = loadCompiledPolicyFromFile(policyFile, stage);
  const api = createOperationalControlPlaneApi({
    ...loaded,
    version: '0.2.0-pack20-21',
    auth: { sessionSecret, apiKeys },
    approvalSecret
  });

  const server = createServer((req: any, res: any) => {
    const contentLength = Number(req.headers?.['content-length'] ?? 0);
    if (Number.isFinite(contentLength) && contentLength > MAX_API_BODY_BYTES) {
      res.writeHead(413, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ schemaVersion: 'aipc.api-error.v1', code: 'AIPC_PAYLOAD_TOO_LARGE', message: 'Request payload exceeds 1 MiB limit.' }));
      if (typeof req.destroy === 'function') req.destroy();
      return;
    }

    const chunks: any[] = [];
    let totalBytes = 0;
    let aborted = false;

    req.on('data', (chunk: any) => {
      if (aborted) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > MAX_API_BODY_BYTES) {
        aborted = true;
        res.writeHead(413, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ schemaVersion: 'aipc.api-error.v1', code: 'AIPC_PAYLOAD_TOO_LARGE', message: 'Request payload exceeds 1 MiB limit.' }));
        if (typeof req.destroy === 'function') req.destroy();
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (aborted) return;
      let body: unknown = undefined;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (raw.trim()) {
        try {
          body = JSON.parse(raw);
        } catch {
          res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ schemaVersion: 'aipc.api-error.v1', code: 'AIPC_INVALID_JSON', message: 'Malformed JSON body.' }));
          return;
        }
      }
      const response = api.handle({ method: req.method ?? 'GET', path: req.url ?? '/', headers: req.headers ?? {}, body });
      res.writeHead(response.status, response.headers);
      res.end(JSON.stringify(response.body, null, 2));
    });
  });

  server.listen(port, host, () => {
    console.log(JSON.stringify({ ok: true, service: 'aipc-api', host, port, policyFile, stage, health: `http://${host}:${port}/health` }, null, 2));
  });
  return server;
}

function parseApiKeysEnv(raw: string | undefined): Record<string, ApiKeyEntry> {
  if (!raw || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw) as Record<string, { role: ApiRole; subject: string }>;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

if (typeof require !== 'undefined' && require.main === module) {
  startApiServer();
}
