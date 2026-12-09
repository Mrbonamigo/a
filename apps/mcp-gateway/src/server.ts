import { createServer } from 'http';
import { readFileSync, mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import { compilePolicySource } from '../../../packages/compiler/src';
import { type NormalizedManifest } from '../../../packages/aipl-ast/src';
import { buildMcpGatewayReport, type McpGatewayTrustConfig, type McpToolCallRequest } from '../../../packages/mcp-gateway/src';
import { buildApprovalResponse } from './approval-response';
import { buildDemoMcpRequests } from './demo-tools';
import { buildGatewayActivityRecord, type McpGatewayActivityRecord, summarizeGatewayActivity } from './ledger-events';
import { createExecutableToolRegistry, type ExecutableToolRegistry } from './tool-registry';
import { createLocalMcpPolicyClient, type McpGatewayOutcome, type McpPolicyClient } from './policy-client';

export interface ExecutableMcpGatewayService {
  readonly schemaVersion: 'aipc.executable-mcp-gateway.v1';
  readonly policyName: string;
  readonly policyVersion: string;
  registry(): ExecutableToolRegistry;
  evaluateToolCall(request: McpToolCallRequest): { result: McpGatewayOutcome; approval: ReturnType<typeof buildApprovalResponse>; activity: McpGatewayActivityRecord };
  runDemo(): ExecutableMcpGatewayDemoReport;
  activity(): McpGatewayActivityRecord[];
}

export interface ExecutableMcpGatewayDemoReport {
  schemaVersion: 'aipc.executable-mcp-gateway-demo.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  registry: ExecutableToolRegistry;
  scenarios: Array<{
    name: string;
    toolName: string;
    server: string;
    expectedPosture: 'allow' | 'approval_or_deny' | 'deny';
    gatewayDecision: string;
    approvalStatus: string;
    evidenceHash: string;
    warnings: string[];
  }>;
  activitySummary: ReturnType<typeof summarizeGatewayActivity>;
  controls: string[];
  limitations: string[];
}

export function createExecutableMcpGatewayService(input: { manifest: NormalizedManifest; trustConfig?: McpGatewayTrustConfig; policyClient?: McpPolicyClient }): ExecutableMcpGatewayService {
  const trustConfig = input.trustConfig ?? { allowedServers: ['approved_mcp_gateway', 'approved_gateway'], blockedServers: ['blocked_mcp_server'] };
  const policyClient = input.policyClient ?? createLocalMcpPolicyClient(input.manifest, trustConfig);
  const activityRecords: McpGatewayActivityRecord[] = [];

  return {
    schemaVersion: 'aipc.executable-mcp-gateway.v1',
    policyName: input.manifest.policyName,
    policyVersion: input.manifest.version,
    registry() {
      return createExecutableToolRegistry(input.manifest, trustConfig);
    },
    evaluateToolCall(request) {
      const result = policyClient.evaluate(request);
      const approval = buildApprovalResponse(result);
      const activity = buildGatewayActivityRecord(result);
      activityRecords.push(activity);
      return { result, approval, activity };
    },
    runDemo() {
      const scenarios = buildDemoMcpRequests(input.manifest.agentic?.agents[0]?.name ?? 'research_agent').map((request) => {
        const evaluation = this.evaluateToolCall(request);
        return {
          name: `${request.tool.name}:${request.operation ?? 'default'}`,
          toolName: request.tool.name,
          server: request.tool.server,
          expectedPosture: request.tool.name === 'mcp.web_search' ? 'allow' as const : request.tool.name === 'mcp.external_email' ? 'approval_or_deny' as const : 'deny' as const,
          gatewayDecision: evaluation.result.gatewayDecision,
          approvalStatus: evaluation.approval.status,
          evidenceHash: evaluation.activity.evidenceHash,
          warnings: evaluation.result.warnings
        };
      });
      return {
        schemaVersion: 'aipc.executable-mcp-gateway-demo.v1',
        generatedAt: new Date().toISOString(),
        policyName: input.manifest.policyName,
        policyVersion: input.manifest.version,
        registry: this.registry(),
        scenarios,
        activitySummary: summarizeGatewayActivity(activityRecords),
        controls: buildMcpGatewayReport(input.manifest, trustConfig).controls,
        limitations: buildMcpGatewayReport(input.manifest, trustConfig).limitations
      };
    },
    activity() {
      return [...activityRecords];
    }
  };
}

export function writeMcpGatewayDemoArtifacts(report: ExecutableMcpGatewayDemoReport, outDir: string): void {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'mcp-gateway-demo-report.json'), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(join(outDir, 'mcp-gateway-demo-report.md'), renderMcpGatewayDemoMarkdown(report));
}

export function renderMcpGatewayDemoMarkdown(report: ExecutableMcpGatewayDemoReport): string {
  const rows = report.scenarios.map((item) => `| ${item.toolName} | ${item.server} | ${item.expectedPosture} | ${item.gatewayDecision} | ${item.approvalStatus} |`).join('\n');
  return `# Executable MCP Gateway Demo Report\n\nPolicy: ${report.policyName}@${report.policyVersion}\n\n## Scenario matrix\n\n| Tool | Server | Expected posture | Gateway decision | Approval status |\n|---|---|---:|---:|---:|\n${rows}\n\n## Activity summary\n\n- Total: ${report.activitySummary.total}\n- Allowed: ${report.activitySummary.allowed}\n- Denied: ${report.activitySummary.denied}\n- Approval required: ${report.activitySummary.approvalRequired}\n\n## Controls\n\n${report.controls.map((item) => `- ${item}`).join('\n')}\n\n## Limitations\n\n${report.limitations.map((item) => `- ${item}`).join('\n')}\n`;
}

export function createMcpGatewayHttpHandler(service: ExecutableMcpGatewayService) {
  return async (request: any, response: any) => {
    try {
      if (request.method === 'GET' && request.url === '/health') return sendJson(response, 200, { status: 'ok', service: 'aipc-mcp-gateway', policyName: service.policyName, policyVersion: service.policyVersion });
      if (request.method === 'GET' && request.url === '/tools') return sendJson(response, 200, service.registry());
      if (request.method === 'GET' && request.url === '/activity') return sendJson(response, 200, { records: service.activity(), summary: summarizeGatewayActivity(service.activity()) });
      if (request.method === 'POST' && request.url === '/tool-call') {
        const body = await readJsonBody(request);
        return sendJson(response, 200, service.evaluateToolCall(body as McpToolCallRequest));
      }
      return sendJson(response, 404, { error: 'not_found', routes: ['/health', '/tools', '/activity', '/tool-call'] });
    } catch (error) {
      return sendJson(response, 500, { error: 'gateway_error', message: error instanceof Error ? error.message : String(error) });
    }
  };
}

export function startMcpGatewayHttpServer(service: ExecutableMcpGatewayService, port = 4190, host = '127.0.0.1') {
  const server = createServer(createMcpGatewayHttpHandler(service));
  server.listen(port, host);
  return server;
}

const MAX_MCP_BODY_BYTES = 1_048_576;

async function readJsonBody(request: any): Promise<unknown> {
  const chunks: any[] = [];
  let totalBytes = 0;
  for await (const chunk of request) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_MCP_BODY_BYTES) {
      if (typeof request.destroy === 'function') request.destroy();
      throw new Error('Request payload exceeds 1 MiB limit.');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8') || '{}';
  return JSON.parse(text);
}

function sendJson(response: any, status: number, body: unknown): void {
  response.statusCode = status;
  response.setHeader('content-type', 'application/json; charset=utf-8');
  response.end(`${JSON.stringify(body, null, 2)}\n`);
}

if (require.main === module) {
  const sourcePath = process.argv[2] ?? 'examples/agentic/mcp-tool-governance-v1.aipl';
  const outDir = process.argv.includes('--out-dir') ? process.argv[process.argv.indexOf('--out-dir') + 1] : undefined;
  const source = readFileSync(sourcePath, 'utf8');
  const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
  if (!compiled.ok) {
    console.error(JSON.stringify(compiled.report, null, 2));
    process.exit(1);
  }
  const success = compiled as Extract<typeof compiled, { ok: true }>;
  const service = createExecutableMcpGatewayService({ manifest: success.manifest });
  const report = service.runDemo();
  if (outDir) {
    writeMcpGatewayDemoArtifacts(report, outDir);
    console.log(`Wrote MCP gateway demo artifacts to ${outDir}`);
  } else {
    console.log(JSON.stringify(report, null, 2));
  }
}
