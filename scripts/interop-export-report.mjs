import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { exportAllCompilerTargets, writeCompilerTargetArtifacts } from '../dist/packages/compiler-targets/src/index.js';
const source = readFileSync('examples/language-cookbook/mcp-governance-standard.aipl', 'utf8');
const compiled = compilePolicySource(source, { sourceName: 'examples/language-cookbook/mcp-governance-standard.aipl', stage: 'production' });
if (!compiled.ok) {
  console.error(JSON.stringify(compiled.report, null, 2));
  process.exit(1);
}
const artifacts = exportAllCompilerTargets({ manifest: compiled.manifest, rego: compiled.rego });
const written = writeCompilerTargetArtifacts(artifacts, 'release/exports/sample-targets');
mkdirSync('docs/interop', { recursive: true });
writeFileSync('docs/interop/sample-export-report.json', `${JSON.stringify({ ok: true, targetCount: artifacts.length, targets: artifacts.map((a) => a.target), written }, null, 2)}\n`, 'utf8');
console.log(JSON.stringify({ ok: true, targetCount: artifacts.length }, null, 2));
