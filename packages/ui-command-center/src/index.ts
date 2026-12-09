import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { ComplianceReport, NormalizedManifest } from '../../aipl-ast/src';
import { BlastRadiusReport } from '../../blast-radius/src';
import { CompileReport } from '../../shared/src';
import { PermissionGraph, UiMetadataArtifact } from '../../graph-engine/src';

export type CommandCenterScreenId =
  | 'command_center'
  | 'policy_studio'
  | 'agent_graph'
  | 'plan_review'
  | 'blast_radius'
  | 'compliance_matrix'
  | 'decision_explorer'
  | 'incident_reconstruction'
  | 'evidence_room'
  | 'registry'
  | 'test_lab'
  | 'mcp_tools';

export interface CommandCenterMetric {
  id: string;
  label: string;
  value: string | number;
  meaning: string;
  tone: 'neutral' | 'good' | 'warning' | 'danger';
}

export interface CommandCenterScreenContract {
  id: CommandCenterScreenId;
  title: string;
  route: string;
  proves: string;
  howToInterpret: string;
  primaryActions: string[];
  exportArtifacts: string[];
  dataRequirements: string[];
  emptyState: string;
  buyerModeSafe: boolean;
}

export interface CommandCenterApiRoute {
  method: 'GET' | 'POST';
  path: string;
  screen: CommandCenterScreenId;
  purpose: string;
  responseContract: string;
}

export interface CommandCenterDemoScenario {
  id: string;
  title: string;
  persona: 'CISO' | 'Legal' | 'Platform Engineering' | 'Product AI Owner' | 'Buyer';
  problem: string;
  policy: string;
  plan: string;
  enforcement: string;
  evidence: string;
  exportNext: string;
}

export interface CommandCenterModel {
  schemaVersion: 'aipc.command-center.v1';
  generatedAt: string;
  policy: {
    policyName: string;
    policyVersion: string;
    stage: string;
    headline: string;
  };
  posture: {
    summary: string;
    riskLevel: string;
    compliancePosture: string;
    evidenceReadiness: string;
  };
  metrics: CommandCenterMetric[];
  screens: CommandCenterScreenContract[];
  apiRoutes: CommandCenterApiRoute[];
  demoScenarios: CommandCenterDemoScenario[];
  onboardingCards: Array<{
    persona: string;
    startScreen: CommandCenterScreenId;
    goal: string;
    firstThreeClicks: string[];
  }>;
}

export interface CommandCenterInput {
  manifest: NormalizedManifest;
  graph: PermissionGraph;
  complianceReport: ComplianceReport;
  compileReport: CompileReport;
  uiMetadata?: UiMetadataArtifact;
  blastRadius?: BlastRadiusReport;
  evidenceCompletenessScore?: number;
  generatedAt?: string;
}

export function buildCommandCenterModel(input: CommandCenterInput): CommandCenterModel {
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const riskLevel = input.blastRadius?.level ?? inferGraphRisk(input.graph);
  const evidenceReadiness = scoreEvidenceReadiness(input.evidenceCompletenessScore);
  const screens = buildScreenContracts();

  return {
    schemaVersion: 'aipc.command-center.v1',
    generatedAt,
    policy: {
      policyName: input.manifest.policyName,
      policyVersion: input.manifest.version,
      stage: input.manifest.lifecycle?.currentStage ?? 'draft',
      headline: input.uiMetadata?.commandCenter.headline ?? 'Agent governance control plane for policy, simulation, runtime enforcement and proof.'
    },
    posture: {
      summary: `${input.graph.summary.agentCount} agents, ${input.graph.summary.toolCount} tools, ${input.graph.summary.riskPathCount} risk paths and ${input.complianceReport.summary.totalControls} compliance checks are available for buyer-grade review.`,
      riskLevel,
      compliancePosture: input.complianceReport.summary.overallPosture,
      evidenceReadiness
    },
    metrics: buildMetrics(input, riskLevel, evidenceReadiness),
    screens,
    apiRoutes: buildCommandCenterApiRoutes(),
    demoScenarios: buildCommandCenterDemoScenarios(input.manifest),
    onboardingCards: buildOnboardingCards()
  };
}

export function writeCommandCenterArtifacts(model: CommandCenterModel, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const filePath = join(outDir, fileName);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, body, 'utf8');
    written.push(filePath);
  };

  write('command-center-model.json', `${JSON.stringify(model, null, 2)}\n`);
  write('screen-contracts.json', `${JSON.stringify(model.screens, null, 2)}\n`);
  write('api-route-catalog.json', `${JSON.stringify(model.apiRoutes, null, 2)}\n`);
  write('demo-seed-data.json', `${JSON.stringify(model.demoScenarios, null, 2)}\n`);
  write('premium-command-center-preview.html', renderCommandCenterHtml(model));
  write('ui-command-center-summary.md', renderCommandCenterMarkdown(model));
  return written;
}

export function renderCommandCenterMarkdown(model: CommandCenterModel): string {
  const metrics = model.metrics.map((metric) => `- ${metric.label}: ${metric.value} — ${metric.meaning}`).join('\n');
  const screens = model.screens.map((screen) => `- ${screen.title} (${screen.route}): ${screen.proves}`).join('\n');
  const routes = model.apiRoutes.map((route) => `- ${route.method} ${route.path}: ${route.purpose}`).join('\n');
  const demos = model.demoScenarios.map((scenario) => `- ${scenario.title}: ${scenario.problem} Export: ${scenario.exportNext}`).join('\n');

  return `# AIPC Premium Command Center\n\n## Policy\n- Name: ${model.policy.policyName}\n- Version: ${model.policy.policyVersion}\n- Stage: ${model.policy.stage}\n\n## Posture\n${model.posture.summary}\n\n## Metrics\n${metrics}\n\n## Screens\n${screens}\n\n## API Routes\n${routes}\n\n## Demo Seed Scenarios\n${demos}\n`;
}

export function renderCommandCenterHtml(model: CommandCenterModel): string {
  const metrics = model.metrics.map((metric) => `
    <article class="metric ${metric.tone}">
      <span>${escapeHtml(metric.label)}</span>
      <strong>${escapeHtml(metric.value)}</strong>
      <p>${escapeHtml(metric.meaning)}</p>
    </article>`).join('\n');
  const screens = model.screens.map((screen) => `
    <article class="screen">
      <div class="route">${escapeHtml(screen.route)}</div>
      <h3>${escapeHtml(screen.title)}</h3>
      <p>${escapeHtml(screen.proves)}</p>
      <details><summary>How to interpret</summary><p>${escapeHtml(screen.howToInterpret)}</p></details>
      <small>Exports: ${screen.exportArtifacts.map(escapeHtml).join(', ')}</small>
    </article>`).join('\n');
  const demos = model.demoScenarios.map((scenario) => `
    <article class="demo">
      <span>${escapeHtml(scenario.persona)}</span>
      <h3>${escapeHtml(scenario.title)}</h3>
      <p><b>Problem:</b> ${escapeHtml(scenario.problem)}</p>
      <p><b>Evidence:</b> ${escapeHtml(scenario.evidence)}</p>
      <small>${escapeHtml(scenario.exportNext)}</small>
    </article>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AIPC Command Center — ${escapeHtml(model.policy.policyName)}</title>
  <style>
    :root { color-scheme: dark; --bg: #070914; --ink: #f7f8ff; --muted: #a7afc2; --panel: rgba(255,255,255,.075); --line: rgba(255,255,255,.15); --cyan: #8be9ff; --violet: #c7a4ff; --amber: #ffd38a; --red: #ff8fa3; --green: #9ef7c7; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: var(--ink); background: radial-gradient(circle at 15% 10%, rgba(139,233,255,.25), transparent 28%), radial-gradient(circle at 85% 0, rgba(199,164,255,.24), transparent 30%), linear-gradient(180deg, #080a16, #11162a 55%, #070914); }
    main { max-width: 1220px; margin: 0 auto; padding: 36px 22px 72px; }
    .shell { border: 1px solid var(--line); border-radius: 34px; overflow:hidden; box-shadow: 0 28px 100px rgba(0,0,0,.36); background: rgba(7,9,20,.72); }
    .topbar { display:flex; justify-content:space-between; align-items:center; padding: 18px 22px; border-bottom: 1px solid var(--line); background: rgba(255,255,255,.04); }
    .brand { display:flex; gap:12px; align-items:center; font-weight:800; letter-spacing:.04em; }
    .orb { width: 32px; height: 32px; border-radius: 50%; background: conic-gradient(from 120deg, var(--cyan), var(--violet), var(--green), var(--cyan)); box-shadow:0 0 32px rgba(139,233,255,.25); }
    .hero { padding: 34px; display:grid; grid-template-columns: 1.1fr .9fr; gap: 24px; }
    .eyebrow, .route, .demo span, .metric span { color: var(--muted); text-transform: uppercase; letter-spacing:.18em; font-size: 11px; }
    h1 { margin: 12px 0; font-size: clamp(38px, 6vw, 76px); line-height:.9; max-width: 760px; }
    h2 { margin: 36px 0 14px; font-size: 26px; }
    h3 { margin: 10px 0; }
    p { color: var(--muted); line-height: 1.62; }
    .radar { border: 1px solid var(--line); border-radius: 30px; min-height: 320px; padding: 22px; background: radial-gradient(circle at center, rgba(139,233,255,.18), transparent 34%), rgba(255,255,255,.045); position: relative; overflow:hidden; }
    .radar:before { content:""; position:absolute; inset:36px; border-radius:50%; border:1px solid rgba(255,255,255,.16); box-shadow:0 0 0 46px rgba(255,255,255,.025), 0 0 0 92px rgba(255,255,255,.018); }
    .pulse { position:absolute; inset:50%; width:120px; height:120px; transform:translate(-50%,-50%); border-radius:50%; background:rgba(139,233,255,.16); border:1px solid rgba(139,233,255,.45); display:grid; place-items:center; text-align:center; font-weight:800; }
    .metrics, .screen-grid, .demo-grid { display:grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 14px; }
    .screen-grid { grid-template-columns: repeat(3, minmax(0,1fr)); }
    .demo-grid { grid-template-columns: repeat(2, minmax(0,1fr)); }
    .metric, .screen, .demo { border:1px solid var(--line); background: var(--panel); border-radius: 24px; padding: 18px; backdrop-filter: blur(18px); }
    .metric strong { display:block; font-size: 30px; margin: 8px 0; }
    .good { border-color: rgba(158,247,199,.35); } .warning { border-color: rgba(255,211,138,.40); } .danger { border-color: rgba(255,143,163,.45); }
    details { margin: 12px 0; } summary { cursor:pointer; color: var(--cyan); }
    small { color: var(--muted); }
    @media (max-width: 960px) { .hero, .metrics, .screen-grid, .demo-grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <main>
    <section class="shell">
      <div class="topbar"><div class="brand"><div class="orb"></div>AIPC COMMAND CENTER</div><div>${escapeHtml(model.policy.stage)} • ${escapeHtml(model.policy.policyVersion)}</div></div>
      <div class="hero">
        <div>
          <div class="eyebrow">Agent Governance Control Plane</div>
          <h1>${escapeHtml(model.policy.headline)}</h1>
          <p>${escapeHtml(model.posture.summary)}</p>
        </div>
        <div class="radar"><div class="pulse">${escapeHtml(model.posture.riskLevel)}<br/>risk</div></div>
      </div>
    </section>
    <h2>Command Metrics</h2>
    <section class="metrics">${metrics}</section>
    <h2>Screen Contracts</h2>
    <section class="screen-grid">${screens}</section>
    <h2>Buyer-Ready Demo Scenarios</h2>
    <section class="demo-grid">${demos}</section>
  </main>
</body>
</html>
`;
}

export function buildCommandCenterApiRoutes(): CommandCenterApiRoute[] {
  return [
    route('GET', '/v1/policies', 'command_center', 'List imported policies and posture summaries.', 'PolicyListResponse'),
    route('POST', '/v1/policies/:name/compile', 'policy_studio', 'Compile AIPL source and return manifest, diagnostics and UI metadata.', 'CompileResponse'),
    route('POST', '/v1/policies/:name/plan', 'plan_review', 'Create plan artifact against current state.', 'PlanReviewResponse'),
    route('POST', '/v1/plans/:id/apply', 'plan_review', 'Apply approved plan and write ledger/state event.', 'ApplyResponse'),
    route('GET', '/v1/policies/:name/graph', 'agent_graph', 'Fetch agent permission graph and visual exports.', 'GraphApiResponse'),
    route('POST', '/v1/policies/:name/blast-radius', 'blast_radius', 'Run explainable blast-radius scenario.', 'BlastRadiusApiResponse'),
    route('POST', '/v1/decide', 'decision_explorer', 'Evaluate runtime decision before action.', 'DecisionTrace'),
    route('GET', '/v1/compliance/:policyName', 'compliance_matrix', 'Return compliance matrix, gaps and evidence requirements.', 'ComplianceMatrixResponse'),
    route('POST', '/v1/tests/run', 'test_lab', 'Run policy test suite and return coverage/golden traces.', 'PolicyTestRun'),
    route('POST', '/v1/attack-sim/run', 'test_lab', 'Run attack simulation profile.', 'AttackSimulationReport'),
    route('GET', '/v1/mcp/tools', 'mcp_tools', 'List discovered/governed MCP tools and trust status.', 'McpToolCatalog'),
    route('POST', '/v1/mcp/tool-call', 'mcp_tools', 'Govern MCP tool call before execution.', 'McpToolGovernanceResult'),
    route('POST', '/v1/evidence/bundles', 'evidence_room', 'Generate evidence room and persona packets.', 'EvidenceRoomBundle'),
    route('POST', '/v1/incidents/:id/reconstruct', 'incident_reconstruction', 'Reconstruct incident timeline and evidence packet.', 'IncidentReconstructionReport')
  ];
}

function route(method: CommandCenterApiRoute['method'], path: string, screen: CommandCenterScreenId, purpose: string, responseContract: string): CommandCenterApiRoute {
  return { method, path, screen, purpose, responseContract };
}

function buildScreenContracts(): CommandCenterScreenContract[] {
  return [
    screen('command_center', 'Command Center', '/', 'Shows the control tower: policies, agents, tools, risk posture, drift, incidents and evidence readiness.', 'Use it as the 90-second buyer orientation. Red/amber metrics decide which deep screen to open next.', ['Open guided demo', 'Generate buyer packet', 'Review critical paths'], ['command-center-model.json', 'buyer-summary-packet.md'], ['policy summaries', 'risk posture', 'evidence readiness'], 'Import a policy or load demo seed data to populate the control tower.', true),
    screen('policy_studio', 'Policy Studio', '/policy-studio', 'Shows that AIPL source compiles into diagnostics, manifest, graph, runtime config and compliance metadata.', 'Start with diagnostics, then preview manifest/graph/Rego outputs before plan/apply.', ['Compile source', 'Run migration', 'Open plan preview'], ['manifest.json', 'compile-report.json', 'policy.rego'], ['policy source', 'compiler diagnostics'], 'Load an AIPL file to begin editing.', false),
    screen('agent_graph', 'Agent Graph', '/agent-graph', 'Proves agent → tool → data/action → approval/evidence relationships visually.', 'Follow critical risk paths first, then inspect missing approval/no evidence paths.', ['Filter critical paths', 'Export graph', 'Open blast radius'], ['graph.json', 'graph.mmd', 'graph-risk-review.md'], ['permission graph'], 'Compile a policy with agentic blocks to render graph nodes.', true),
    screen('plan_review', 'Plan Review', '/plan-review', 'Proves changes are reviewed before apply with semantic, compliance, graph and blast deltas.', 'Blockers matter more than raw change count. Expansion of scope and approval removal should be treated as high-risk.', ['Approve plan', 'Reject plan', 'Export summary'], ['plan.json', 'plan-summary.md', 'plan-risk-delta.json'], ['plan artifact', 'current state'], 'Create a plan against local state to review changes.', false),
    screen('blast_radius', 'Blast Radius', '/blast-radius', 'Turns agent permissions into explainable operational exposure.', 'Review the score, worst-case path and contributing factors before deciding whether controls are sufficient.', ['Run scenario', 'Compare delta', 'Export report'], ['blast-radius-report.json', 'blast-radius-report.md'], ['manifest', 'graph', 'scenario'], 'Select a scenario fixture or create one manually.', true),
    screen('compliance_matrix', 'Compliance Matrix', '/compliance', 'Maps technical controls, gaps, evidence requirements and remediation across frameworks.', 'Treat this as technical governance evidence, not a legal conclusion.', ['Filter gaps', 'Export legal packet', 'Open evidence room'], ['compliance-matrix.json', 'compliance-library-report.md'], ['compliance report', 'framework packs'], 'Generate compliance library artifacts first.', true),
    screen('decision_explorer', 'Decision Explorer', '/decisions', 'Shows runtime decisions, final effects, traces, approvals, policy hashes and ledger links.', 'A denied action with a strong explanation is positive evidence, not a product failure.', ['Replay trace', 'Export decision', 'Record ledger event'], ['decision-trace.json', 'ledger-event.json'], ['runtime input', 'manifest'], 'Run a decision sample to populate traces.', false),
    screen('incident_reconstruction', 'Incident Reconstruction', '/incidents', 'Rebuilds timeline, accountability map, control failure matrix and evidence packet.', 'Look for control failure reason and whether remediation is accepted.', ['Open incident', 'Reconstruct', 'Export legal packet'], ['incident-reconstruction.json', 'buyer-legal-review-packet.md'], ['ledger events', 'incident id'], 'Record and open an incident to reconstruct it.', false),
    screen('evidence_room', 'Evidence Room', '/evidence-room', 'Packages buyer, CISO, legal, platform and regulator packets from generated artifacts.', 'The completeness score tells whether the room is buyer-facing or still internal preview.', ['Generate packets', 'Open offline HTML', 'Export persona packet'], ['evidence-room-manifest.json', 'offline-review.html'], ['compiled artifacts', 'optional tests/ledger/attacks'], 'Generate an evidence-room bundle.', true),
    screen('registry', 'Registry', '/registry', 'Shows versions, stages, promotions, rollbacks, drift and suspension records.', 'Review current version, previous version and promotion metadata before trusting runtime state.', ['Inspect version', 'Promote', 'Rollback'], ['registry-index.json', 'governance-report.json'], ['registry state'], 'Register or apply a policy to populate registry state.', false),
    screen('test_lab', 'Test Lab', '/test-lab', 'Proves policies have tests, coverage, regression and attack simulation outputs.', 'Coverage should include deny, approval, risky path and evidence cases, not only happy paths.', ['Run tests', 'Run attack sim', 'Export evidence'], ['policy-test-report.md', 'attack-simulation-report.md'], ['test suite', 'attack profile'], 'Attach a policy test suite or attack scenario file.', true),
    screen('mcp_tools', 'MCP Tools', '/mcp-tools', 'Govern tool discovery and tool calls before agent execution.', 'Unknown servers and code/data-export tools should require explicit trust or approval.', ['Classify tools', 'Govern call', 'Open ledger events'], ['mcp-tool-catalog.json', 'mcp-tool-governance-result.json'], ['MCP tool call request', 'trust config'], 'Load an MCP tool call sample to evaluate gateway behavior.', true)
  ];
}

function screen(id: CommandCenterScreenId, title: string, routePath: string, proves: string, howToInterpret: string, primaryActions: string[], exportArtifacts: string[], dataRequirements: string[], emptyState: string, buyerModeSafe: boolean): CommandCenterScreenContract {
  return { id, title, route: routePath, proves, howToInterpret, primaryActions, exportArtifacts, dataRequirements, emptyState, buyerModeSafe };
}

function buildMetrics(input: CommandCenterInput, riskLevel: string, evidenceReadiness: string): CommandCenterMetric[] {
  return [
    { id: 'agents', label: 'Agents', value: input.graph.summary.agentCount, meaning: 'Declared operational agent identities available for governance.', tone: 'neutral' },
    { id: 'tools', label: 'Tools', value: input.graph.summary.toolCount, meaning: 'Action surfaces connected to agents.', tone: input.graph.summary.toolCount > 0 ? 'good' : 'warning' },
    { id: 'risk_paths', label: 'Risk Paths', value: input.graph.summary.riskPathCount, meaning: 'Paths needing review because they touch sensitive or external surfaces.', tone: input.graph.summary.criticalRiskPathCount > 0 ? 'danger' : input.graph.summary.riskPathCount > 0 ? 'warning' : 'good' },
    { id: 'compliance', label: 'Compliance', value: input.complianceReport.summary.overallPosture, meaning: `${input.complianceReport.summary.coveredControls} covered controls out of ${input.complianceReport.summary.totalControls}.`, tone: input.complianceReport.summary.overallPosture === 'strong' ? 'good' : input.complianceReport.summary.overallPosture === 'moderate' ? 'warning' : 'danger' },
    { id: 'blast_radius', label: 'Blast Radius', value: riskLevel, meaning: input.blastRadius ? `Score ${input.blastRadius.score} from explainable dimensions.` : 'Inferred from graph until a scenario is run.', tone: riskLevel === 'critical' || riskLevel === 'high' ? 'warning' : 'good' },
    { id: 'diagnostics', label: 'Diagnostics', value: input.compileReport.diagnostics.length, meaning: 'Compiler diagnostics available for review.', tone: input.compileReport.diagnostics.some((item) => item.severity === 'error') ? 'danger' : 'good' },
    { id: 'evidence', label: 'Evidence', value: evidenceReadiness, meaning: 'Evidence-room readiness based on generated artifacts.', tone: evidenceReadiness === 'buyer-ready' ? 'good' : evidenceReadiness === 'internal-preview' ? 'warning' : 'danger' },
    { id: 'screens', label: 'Screens', value: 12, meaning: 'Buyer-grade Command Center surfaces specified.', tone: 'good' }
  ];
}

function buildCommandCenterDemoScenarios(manifest: NormalizedManifest): CommandCenterDemoScenario[] {
  const name = manifest.policyName;
  return [
    { id: 'external-email-agent', title: 'External Email Agent Governance', persona: 'CISO', problem: 'An agent can draft or send external messages and may leak sensitive context.', policy: `${name} declares allowed and forbidden external communication actions.`, plan: 'Plan review shows approval/evidence changes before apply.', enforcement: 'PDP/MCP blocks dangerous send actions unless policy and approval allow them.', evidence: 'Decision trace, graph risk path, blast-radius report and ledger event prove the control.', exportNext: 'ciso-packet.md' },
    { id: 'finance-approval-agent', title: 'Finance Approval Agent', persona: 'Product AI Owner', problem: 'A finance agent touches high-impact recommendations and needs dual-control governance.', policy: `${name} maps financial actions to approval and audit requirements.`, plan: 'Plan exposes scope expansion and approval changes.', enforcement: 'Runtime denies release actions or requires approval before execution.', evidence: 'Policy tests and blast-radius report show residual risk.', exportNext: 'buyer-summary-packet.md' },
    { id: 'support-pii-agent', title: 'Support PII Agent', persona: 'Legal', problem: 'Support agents can touch customer PII and create retention/redaction questions.', policy: `${name} connects data classification and evidence policies.`, plan: 'Compliance delta highlights gained/lost controls.', enforcement: 'Decision traces include redaction-ready metadata.', evidence: 'Compliance matrix and legal packet document gaps and limitations.', exportNext: 'legal-compliance-packet.md' },
    { id: 'mcp-tool-agent', title: 'MCP Tool Call Governance', persona: 'Platform Engineering', problem: 'Agentic tools are discovered dynamically and their schemas may be untrusted.', policy: `${name} governs tool risk categories and allowlist trust.`, plan: 'Plan shows new runtime surfaces.', enforcement: 'MCP gateway classifies and blocks or escalates risky calls.', evidence: 'MCP result, ledger events and attack simulation become review artifacts.', exportNext: 'platform-engineering-packet.md' },
    { id: 'browser-saas-agent', title: 'Browser/SaaS Agent Diligence', persona: 'Buyer', problem: 'Browser agents can perform chained actions across SaaS surfaces.', policy: `${name} describes forbidden actions, approvals and evidence boundaries.`, plan: 'Blast delta explains exposure change before deployment.', enforcement: 'Runtime hooks and OTel traces preserve decision context.', evidence: 'Offline evidence room gives buyer a self-guided review path.', exportNext: 'offline-review.html' }
  ];
}

function buildOnboardingCards(): CommandCenterModel['onboardingCards'] {
  return [
    { persona: 'CISO', startScreen: 'agent_graph', goal: 'Understand what agents can do and which paths are risky.', firstThreeClicks: ['Open Agent Graph', 'Filter critical risk paths', 'Export graph-risk-review.md'] },
    { persona: 'Legal/Compliance', startScreen: 'compliance_matrix', goal: 'Review technical evidence, mappings and limitation notes.', firstThreeClicks: ['Open Compliance Matrix', 'Filter gaps', 'Generate legal packet'] },
    { persona: 'Platform Engineering', startScreen: 'policy_studio', goal: 'Validate integration contracts and runtime surfaces.', firstThreeClicks: ['Open Policy Studio', 'Compile source', 'Open runtime fabric contract'] },
    { persona: 'Product AI Owner', startScreen: 'plan_review', goal: 'Review safe rollout impact before production changes.', firstThreeClicks: ['Open Plan Review', 'Inspect blockers', 'Approve or reject plan'] },
    { persona: 'Buyer/Diligence', startScreen: 'evidence_room', goal: 'Walk the product evidence without founder narration.', firstThreeClicks: ['Open Evidence Room', 'Read buyer summary', 'Open offline-review.html'] }
  ];
}

function inferGraphRisk(graph: PermissionGraph): string {
  if (graph.summary.criticalRiskPathCount > 0) return 'critical';
  if (graph.summary.riskPathCount > 2) return 'high';
  if (graph.summary.riskPathCount > 0) return 'medium';
  return 'low';
}

function scoreEvidenceReadiness(score?: number): string {
  if (score === undefined) return 'not-generated';
  if (score >= 90) return 'buyer-ready';
  if (score >= 70) return 'internal-preview';
  return 'incomplete';
}

function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
