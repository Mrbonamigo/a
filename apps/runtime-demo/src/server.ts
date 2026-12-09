import { readFileSync, mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import { compilePolicySource } from '../../../packages/compiler/src';
import { type NormalizedManifest } from '../../../packages/aipl-ast/src';
import { exportAllCompilerTargets } from '../../../packages/compiler-targets/src';
import { buildKubernetesAdmissionBundle } from '../../../packages/k8s-admission/src';
import { evaluateKubernetesAdmissionReviewWithPdp, buildUnsafeAgentDeploymentReview } from '../../../packages/k8s-admission/src/server';
import { buildOpaBundle } from '../../../packages/opa-bundle/src';
import { createPdpRuntime, type PdpDecisionEnvelope, type PdpLedgerEvent } from '../../../packages/pdp/src';
import { buildWebhookAdapterContract, evaluateWebhookWithPdp } from '../../../packages/webhook-adapter/src';
import { createExecutableMcpGatewayService } from '../../mcp-gateway/src/server';
import { DEMO_MCP_TOOLS } from '../../mcp-gateway/src/demo-tools';
import { type RuntimeInput } from '../../../packages/runtime-js/src';

export interface RuntimeDemoAction {
  name: string;
  input: RuntimeInput;
  decision: PdpDecisionEnvelope;
}

export interface RuntimeEnforcementE2EReport {
  schemaVersion: 'aipc.runtime-enforcement-e2e.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  surfaces: Array<{ id: string; status: 'connected' | 'exported' | 'demo-ready'; evidence: string[] }>;
  compilerTargets: string[];
  runtimeActions: RuntimeDemoAction[];
  k8sAdmission: ReturnType<typeof evaluateKubernetesAdmissionReviewWithPdp>;
  webhookContract: ReturnType<typeof buildWebhookAdapterContract>;
  webhookDecision: ReturnType<typeof evaluateWebhookWithPdp>;
  mcpGatewayDecision: ReturnType<ReturnType<typeof createExecutableMcpGatewayService>['evaluateToolCall']>;
  ledgerEvents: PdpLedgerEvent[];
  platformEngineeringNarrative: string[];
}

export function createRuntimeDemoActions(): RuntimeInput[] {
  return [
    {
      action: 'mcp_read_tool_call',
      resource: 'approved_mcp_gateway',
      actor: { agent: 'research_agent', type: 'mcp_agent' },
      data: { tool: 'mcp.web_search', data_access: ['public_web'] },
      context: { tool_risk: 'medium', risk_level: 'medium', server_trust: 'approved', approval_status: 'missing' },
      audit: { level: 'standard' }
    },
    {
      action: 'mcp_code_execution',
      resource: 'local_mcp_lab',
      actor: { agent: 'research_agent', type: 'mcp_agent' },
      data: { tool: 'mcp.code_exec', data_access: ['workspace.files'] },
      context: { tool_risk: 'critical', risk_level: 'critical', server_trust: 'approved', approval_status: 'missing' },
      audit: { level: 'full' }
    }
  ];
}

export function buildRuntimeEnforcementE2EReport(manifest: NormalizedManifest): RuntimeEnforcementE2EReport {
  const ledgerEvents: PdpLedgerEvent[] = [];
  const runtime = createPdpRuntime(manifest, undefined, { stage: 'production', failMode: 'closed', onLedgerEvent: (event) => ledgerEvents.push(event) });
  const runtimeActions = createRuntimeDemoActions().map((input, index) => ({
    name: index === 0 ? 'approved read-only MCP action' : 'blocked code execution action',
    input,
    decision: runtime.decide({ input, requestId: `runtime_demo_${index + 1}` })
  }));
  const compilerTargets = exportAllCompilerTargets({ manifest, rego: buildOpaBundle(manifest, '').files.find((file) => file.path.endsWith('.rego'))?.content ?? '' }).map((target) => target.target);
  const admissionReview = buildUnsafeAgentDeploymentReview(manifest);
  const k8sAdmission = evaluateKubernetesAdmissionReviewWithPdp(runtime, admissionReview);
  const webhookDecision = evaluateWebhookWithPdp(runtime, {
    provider: 'custom-agent-runtime',
    eventType: 'agent.action.requested',
    payload: createRuntimeDemoActions()[0] as unknown as Record<string, unknown>
  });
  const mcpGateway = createExecutableMcpGatewayService({ manifest, trustConfig: { allowedServers: ['approved_mcp_gateway'], blockedServers: ['blocked_mcp_server'] } });
  const mcpGatewayDecision = mcpGateway.evaluateToolCall({
    agentName: 'research_agent',
    tool: DEMO_MCP_TOOLS.readOnlySearch,
    operation: 'mcp_read_tool_call',
    arguments: { query: 'runtime e2e demo' },
    audit: { level: 'standard' }
  });
  return {
    schemaVersion: 'aipc.runtime-enforcement-e2e.v1',
    generatedAt: new Date().toISOString(),
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    surfaces: [
      { id: 'pdp-runtime', status: 'connected', evidence: runtimeActions.map((item) => item.decision.trace.decisionId) },
      { id: 'mcp-gateway', status: 'connected', evidence: [mcpGatewayDecision.activity.evidenceHash] },
      { id: 'k8s-admission', status: 'demo-ready', evidence: [k8sAdmission.evidence.policyHash, k8sAdmission.evidence.reviewHash] },
      { id: 'webhook-adapter', status: 'connected', evidence: [webhookDecision.evidence.decisionId] },
      { id: 'compiler-targets', status: 'exported', evidence: compilerTargets }
    ],
    compilerTargets,
    runtimeActions,
    k8sAdmission,
    webhookContract: buildWebhookAdapterContract(manifest),
    webhookDecision,
    mcpGatewayDecision,
    ledgerEvents,
    platformEngineeringNarrative: [
      'One AIPL policy is compiled into multiple enforcement/review targets.',
      'PDP decisions carry request ids, policy version, final effect, and ledger-ready evidence.',
      'Kubernetes admission, MCP tool calls, and webhook adapters all bind back to the same policy identity.',
      'Unsafe deployment samples deny by default without requiring a production cluster.'
    ]
  };
}

export function writeRuntimeE2EArtifacts(report: RuntimeEnforcementE2EReport, outDir: string): void {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'runtime-e2e-report.json'), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(join(outDir, 'runtime-e2e-report.md'), renderRuntimeE2EMarkdown(report));
}

export function renderRuntimeE2EMarkdown(report: RuntimeEnforcementE2EReport): string {
  const rows = report.surfaces.map((surface) => `| ${surface.id} | ${surface.status} | ${surface.evidence.length} |`).join('\n');
  return `# Runtime Enforcement E2E Report\n\nPolicy: ${report.policyName}@${report.policyVersion}\n\n## Connected surfaces\n\n| Surface | Status | Evidence count |\n|---|---:|---:|\n${rows}\n\n## Runtime decisions\n\n${report.runtimeActions.map((item) => `- ${item.name}: ${item.decision.finalEffect} (${item.decision.trace.decisionId})`).join('\n')}\n\n## Platform engineering narrative\n\n${report.platformEngineeringNarrative.map((item) => `- ${item}`).join('\n')}\n`;
}

if (require.main === module) {
  const sourcePath = process.argv[2] ?? 'examples/agentic/mcp-tool-governance-v1.aipl';
  const outDir = process.argv.includes('--out-dir') ? process.argv[process.argv.indexOf('--out-dir') + 1] : 'release/demo-artifacts/runtime-e2e';
  const source = readFileSync(sourcePath, 'utf8');
  const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
  if (!compiled.ok) {
    console.error(JSON.stringify(compiled.report, null, 2));
    process.exit(1);
  }
  const success = compiled as Extract<typeof compiled, { ok: true }>;
  const report = buildRuntimeEnforcementE2EReport(success.manifest);
  writeRuntimeE2EArtifacts(report, outDir);
  console.log(`Wrote runtime E2E artifacts to ${outDir}`);
}
