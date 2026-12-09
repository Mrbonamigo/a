import { createRequire } from 'module';
import { mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';

const require = createRequire(import.meta.url);
const { readFileSync } = require('fs');
const { compilePolicySource } = require('../dist/packages/compiler/src/index.js');
const { createPdpRuntime } = require('../dist/packages/pdp/src/index.js');
const { buildTraceChain, renderTraceChainMarkdown } = require('../dist/packages/otel-adapter/src/tracer.js');
const { exportSiemBundle, renderSiemExportMarkdown } = require('../dist/packages/siem-export/src/index.js');
const { reconstructIncident, renderIncidentReconstructionMarkdown } = require('../dist/packages/incident-reconstruction/src/index.js');
const { createRuntimeDemoActions } = require('../dist/apps/runtime-demo/src/server.js');

const outDir = process.argv.includes('--out-dir') ? process.argv[process.argv.indexOf('--out-dir') + 1] : 'release/demo-artifacts/observability';
const sourcePath = process.argv[2]?.endsWith('.aipl') ? process.argv[2] : 'examples/agentic/mcp-tool-governance-v1.aipl';

const source = readFileSync(sourcePath, 'utf8');
const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
if (!compiled.ok) {
  console.error(JSON.stringify(compiled.report, null, 2));
  process.exit(1);
}

const ledgerEvents = [];
const runtime = createPdpRuntime(compiled.manifest, undefined, { stage: 'production', failMode: 'closed', onLedgerEvent: (event) => ledgerEvents.push(event) });
const actions = createRuntimeDemoActions();
const decisions = [
  runtime.decide({ input: actions[0], requestId: 'obs_runtime_allow_001' }),
  runtime.decide({ input: actions[1], requestId: 'obs_runtime_deny_001' })
];
const traceChain = buildTraceChain(compiled.manifest, decisions, ledgerEvents);
const genericBundle = exportSiemBundle(traceChain, 'generic-jsonl');
const splunkBundle = exportSiemBundle(traceChain, 'splunk');
const sentinelBundle = exportSiemBundle(traceChain, 'sentinel');
const datadogBundle = exportSiemBundle(traceChain, 'datadog');
const incident = reconstructIncident({ manifest: compiled.manifest, decisions, ledgerEvents, evidenceBundleIds: ['buyer-summary-packet', 'ciso-packet'] });

mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'trace-chain.json'), `${JSON.stringify(traceChain, null, 2)}\n`);
writeFileSync(join(outDir, 'trace-chain.md'), renderTraceChainMarkdown(traceChain));
writeFileSync(join(outDir, 'siem-generic-jsonl.jsonl'), genericBundle.content);
writeFileSync(join(outDir, 'siem-splunk.jsonl'), splunkBundle.content);
writeFileSync(join(outDir, 'siem-sentinel.json'), sentinelBundle.content);
writeFileSync(join(outDir, 'siem-datadog.json'), datadogBundle.content);
writeFileSync(join(outDir, 'siem-export-summary.md'), renderSiemExportMarkdown(genericBundle));
writeFileSync(join(outDir, 'incident-reconstruction-report.json'), `${JSON.stringify(incident, null, 2)}\n`);
writeFileSync(join(outDir, 'incident-reconstruction-report.md'), renderIncidentReconstructionMarkdown(incident));
writeFileSync(join('examples/incidents', 'external-email-agent-high-risk-action.incident.json'), `${JSON.stringify({ traceChain, incident }, null, 2)}\n`);
console.log(`Wrote observability and incident artifacts to ${outDir}`);
