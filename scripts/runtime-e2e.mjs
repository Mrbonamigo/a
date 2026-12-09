import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { buildRuntimeEnforcementE2EReport, renderRuntimeE2EMarkdown } from '../dist/apps/runtime-demo/src/server.js';

const sourcePath = process.argv[2] ?? 'examples/agentic/mcp-tool-governance-v1.aipl';
const outDir = process.argv.includes('--out-dir') ? process.argv[process.argv.indexOf('--out-dir') + 1] : 'release/demo-artifacts/runtime-e2e';
const source = readFileSync(sourcePath, 'utf8');
const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
if (!compiled.ok) {
  console.error(JSON.stringify(compiled.diagnostics, null, 2));
  process.exit(1);
}
const report = buildRuntimeEnforcementE2EReport(compiled.manifest);
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'runtime-e2e-report.json'), `${JSON.stringify(report, null, 2)}\n`);
writeFileSync(join(outDir, 'runtime-e2e-report.md'), renderRuntimeE2EMarkdown(report));
console.log(JSON.stringify({ status: 'passed', outDir, surfaces: report.surfaces.length, targets: report.compilerTargets.length }, null, 2));
