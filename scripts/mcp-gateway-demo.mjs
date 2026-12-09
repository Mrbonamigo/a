import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { createExecutableMcpGatewayService, renderMcpGatewayDemoMarkdown } from '../dist/apps/mcp-gateway/src/server.js';

const sourcePath = process.argv[2] ?? 'examples/agentic/mcp-tool-governance-v1.aipl';
const outDir = process.argv.includes('--out-dir') ? process.argv[process.argv.indexOf('--out-dir') + 1] : 'release/demo-artifacts/mcp-gateway';
const source = readFileSync(sourcePath, 'utf8');
const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
if (!compiled.ok) {
  console.error(JSON.stringify(compiled.diagnostics, null, 2));
  process.exit(1);
}
const service = createExecutableMcpGatewayService({ manifest: compiled.manifest, trustConfig: { allowedServers: ['approved_mcp_gateway'], blockedServers: ['blocked_mcp_server'] } });
const report = service.runDemo();
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'mcp-gateway-demo-report.json'), `${JSON.stringify(report, null, 2)}\n`);
writeFileSync(join(outDir, 'mcp-gateway-demo-report.md'), renderMcpGatewayDemoMarkdown(report));
console.log(JSON.stringify({ status: 'passed', outDir, scenarios: report.scenarios.length, summary: report.activitySummary }, null, 2));
