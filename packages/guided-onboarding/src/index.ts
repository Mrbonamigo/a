import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { ComplianceReport, NormalizedManifest } from '../../aipl-ast/src';
import { BlastRadiusReport, buildBlastRadiusReport, renderBlastRadiusMarkdown } from '../../blast-radius/src';
import { CompileReport } from '../../shared/src';
import { PermissionGraph, renderGraphMermaid } from '../../graph-engine/src';
import { buildComplianceMatrixExport, buildEvidenceCompleteness } from '../../compliance-library/src';
import { buildEvidenceRoomBundle, writeEvidenceRoomArtifacts } from '../../evidence-room/src';
import { buildPdpRuntimeSummary } from '../../pdp/src';

export type OnboardingPersonaId = 'ciso' | 'legal_compliance' | 'platform_engineering' | 'product_ai_owner' | 'buyer_diligence';
export type GuidedTourScreenId =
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

export interface OnboardingPersonaRoute {
  id: OnboardingPersonaId;
  label: string;
  headline: string;
  goal: string;
  startScreen: GuidedTourScreenId;
  recommendedDurationMinutes: number;
  primaryQuestions: string[];
  firstThreeClicks: string[];
  exportsToGenerate: string[];
  sensitiveInternalsVisible: boolean;
}

export interface FirstRunChecklistItem {
  id: string;
  label: string;
  whyItMatters: string;
  commandOrScreen: string;
  completedByArtifact: string;
  personaIds: OnboardingPersonaId[];
}

export interface GuidedTourStep {
  id: string;
  screen: GuidedTourScreenId;
  title: string;
  target: string;
  body: string;
  example: string;
  buyerSafe: boolean;
  completionSignal: string;
}

export interface GuidedTour {
  id: string;
  personaId: OnboardingPersonaId;
  title: string;
  route: GuidedTourScreenId[];
  estimatedMinutes: number;
  steps: GuidedTourStep[];
  completionCriteria: string[];
}

export interface DemoNarrativeCard {
  id: string;
  title: string;
  persona: OnboardingPersonaId;
  problem: string;
  policy: string;
  plan: string;
  enforcement: string;
  evidence: string;
  export: string;
}

export interface DemoScenarioBundle {
  id: string;
  title: string;
  description: string;
  policyExamplePath: string;
  runtimeInputPath?: string;
  scenarioPath?: string;
  personaIds: OnboardingPersonaId[];
  narrative: DemoNarrativeCard;
  generatedArtifacts: Array<{
    id: string;
    label: string;
    fileName: string;
    purpose: string;
  }>;
}

export interface GuidedOnboardingModel {
  schemaVersion: 'aipc.guided-onboarding.v1';
  generatedAt: string;
  policy: {
    policyName: string;
    policyVersion: string;
    stage: string;
  };
  personas: OnboardingPersonaRoute[];
  firstRunChecklist: FirstRunChecklistItem[];
  guidedTours: GuidedTour[];
  demoScenarios: DemoScenarioBundle[];
  buyerMode: {
    enabled: boolean;
    hiddenFields: string[];
    visibleExports: string[];
    limitationNote: string;
  };
  readiness: {
    tourCount: number;
    demoScenarioCount: number;
    checklistItemCount: number;
    buyerSafeTourSteps: number;
    status: 'ready' | 'needs_review';
  };
}

export interface GuidedOnboardingInput {
  manifest: NormalizedManifest;
  graph: PermissionGraph;
  complianceReport: ComplianceReport;
  compileReport: CompileReport;
  blastRadius?: BlastRadiusReport;
  generatedAt?: string;
  buyerMode?: boolean;
}

export interface DemoScenarioArtifactInput extends GuidedOnboardingInput {
  outDir: string;
}

const SCREEN_ORDER: GuidedTourScreenId[] = [
  'command_center',
  'policy_studio',
  'agent_graph',
  'plan_review',
  'blast_radius',
  'compliance_matrix',
  'decision_explorer',
  'incident_reconstruction',
  'evidence_room',
  'registry',
  'test_lab',
  'mcp_tools'
];

export function buildGuidedOnboardingModel(input: GuidedOnboardingInput): GuidedOnboardingModel {
  const personas = buildPersonaRoutes();
  const guidedTours = personas.map((persona) => buildGuidedTour(persona, input));
  const buyerModeEnabled = input.buyerMode ?? true;
  const buyerSafeTourSteps = guidedTours.flatMap((tour) => tour.steps).filter((step) => step.buyerSafe).length;
  const demoScenarios = buildDemoScenarioBundles(input.manifest);

  return {
    schemaVersion: 'aipc.guided-onboarding.v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    policy: {
      policyName: input.manifest.policyName,
      policyVersion: input.manifest.version,
      stage: input.manifest.lifecycle?.currentStage ?? 'draft'
    },
    personas,
    firstRunChecklist: buildFirstRunChecklist(),
    guidedTours,
    demoScenarios,
    buyerMode: {
      enabled: buyerModeEnabled,
      hiddenFields: [
        'raw_prompt_body',
        'sensitive_runtime_payloads',
        'private_registry_paths',
        'full_ledger_event_payloads',
        'internal_security_notes'
      ],
      visibleExports: [
        'buyer_summary_packet.md',
        'offline-review.html',
        'graph.mmd',
        'blast-radius-report.md',
        'compliance-matrix.json',
        'evidence-completeness-score.json'
      ],
      limitationNote: 'Buyer mode is designed to explain value and evidence without exposing sensitive runtime payloads, private ledger material or operational secrets.'
    },
    readiness: {
      tourCount: guidedTours.length,
      demoScenarioCount: demoScenarios.length,
      checklistItemCount: 8,
      buyerSafeTourSteps,
      status: guidedTours.length >= 5 && demoScenarios.length >= 6 ? 'ready' : 'needs_review'
    }
  };
}

export function writeGuidedOnboardingArtifacts(model: GuidedOnboardingModel, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const filePath = join(outDir, fileName);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, body, 'utf8');
    written.push(filePath);
  };

  write('guided-onboarding-model.json', `${JSON.stringify(model, null, 2)}\n`);
  write('persona-routes.json', `${JSON.stringify(model.personas, null, 2)}\n`);
  write('first-run-checklist.json', `${JSON.stringify(model.firstRunChecklist, null, 2)}\n`);
  write('guided-tours.json', `${JSON.stringify(model.guidedTours, null, 2)}\n`);
  write('demo-scenarios.json', `${JSON.stringify(model.demoScenarios, null, 2)}\n`);
  write('guided-onboarding-guide.md', renderGuidedOnboardingMarkdown(model));
  write('guided-onboarding-preview.html', renderGuidedOnboardingHtml(model));

  for (const tour of model.guidedTours) {
    write(`tours/${tour.id}.json`, `${JSON.stringify(tour, null, 2)}\n`);
    write(`tours/${tour.id}.md`, renderTourMarkdown(tour));
  }

  for (const scenario of model.demoScenarios) {
    write(`demo-scenarios/${scenario.id}.json`, `${JSON.stringify(scenario, null, 2)}\n`);
    write(`demo-scenarios/${scenario.id}.md`, renderDemoScenarioMarkdown(scenario));
  }

  return written;
}

export function writeDemoScenarioArtifacts(input: DemoScenarioArtifactInput): string[] {
  const outDir = input.outDir;
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const filePath = join(outDir, fileName);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, body, 'utf8');
    written.push(filePath);
  };

  const blast = input.blastRadius ?? buildBlastRadiusReport({ manifest: input.manifest, graph: input.graph });
  const evidenceRoom = buildEvidenceRoomBundle({
    manifest: input.manifest,
    graph: input.graph,
    complianceReport: input.complianceReport,
    compileReport: input.compileReport,
    blastRadius: blast,
    runtimeFabric: buildPdpRuntimeSummary(input.manifest, input.complianceReport),
    uiMetadata: undefined
  });
  const complianceMatrix = buildComplianceMatrixExport(input.complianceReport);
  const evidenceCompleteness = buildEvidenceCompleteness(input.complianceReport);

  write('graph.mmd', renderGraphMermaid(input.graph));
  write('blast-radius-report.json', `${JSON.stringify(blast, null, 2)}\n`);
  write('blast-radius-report.md', renderBlastRadiusMarkdown(blast));
  write('compliance-matrix.json', `${JSON.stringify(complianceMatrix, null, 2)}\n`);
  write('evidence-completeness-score.json', `${JSON.stringify(evidenceCompleteness, null, 2)}\n`);
  written.push(...writeEvidenceRoomArtifacts(evidenceRoom, join(outDir, 'evidence-room')));

  const scenarioIndex = {
    schemaVersion: 'aipc.demo-scenario-artifacts.v1',
    generatedAt: new Date().toISOString(),
    policyName: input.manifest.policyName,
    policyVersion: input.manifest.version,
    artifacts: written.map((path) => ({ path, purpose: inferArtifactPurpose(path) }))
  };
  write('demo-artifact-index.json', `${JSON.stringify(scenarioIndex, null, 2)}\n`);
  return written;
}

export function renderGuidedOnboardingMarkdown(model: GuidedOnboardingModel): string {
  const personas = model.personas.map((persona) => `- ${persona.label}: ${persona.goal} Start: ${persona.startScreen}. Exports: ${persona.exportsToGenerate.join(', ')}`).join('\n');
  const checklist = model.firstRunChecklist.map((item) => `- [ ] ${item.label}: ${item.whyItMatters} (${item.commandOrScreen})`).join('\n');
  const tours = model.guidedTours.map((tour) => `- ${tour.title}: ${tour.steps.length} steps, ${tour.estimatedMinutes} minutes`).join('\n');
  const demos = model.demoScenarios.map((scenario) => `- ${scenario.title}: ${scenario.narrative.problem}`).join('\n');

  return `# AIPC Guided Onboarding\n\n## Policy\n- Name: ${model.policy.policyName}\n- Version: ${model.policy.policyVersion}\n- Stage: ${model.policy.stage}\n\n## Persona Routes\n${personas}\n\n## First-Run Checklist\n${checklist}\n\n## Guided Tours\n${tours}\n\n## Demo Scenarios\n${demos}\n\n## Buyer Mode\n- Enabled: ${model.buyerMode.enabled}\n- Hidden fields: ${model.buyerMode.hiddenFields.join(', ')}\n- Limitation: ${model.buyerMode.limitationNote}\n`;
}

export function renderGuidedOnboardingHtml(model: GuidedOnboardingModel): string {
  const personas = model.personas.map((persona) => `
    <article class="card">
      <span>${escapeHtml(persona.label)}</span>
      <h3>${escapeHtml(persona.headline)}</h3>
      <p>${escapeHtml(persona.goal)}</p>
      <small>Start: ${escapeHtml(persona.startScreen)} • ${persona.recommendedDurationMinutes} min</small>
    </article>`).join('\n');
  const checklist = model.firstRunChecklist.map((item) => `<li><b>${escapeHtml(item.label)}</b><br/><small>${escapeHtml(item.whyItMatters)}</small></li>`).join('\n');
  const demos = model.demoScenarios.map((scenario) => `
    <article class="demo">
      <span>${escapeHtml(scenario.narrative.persona)}</span>
      <h3>${escapeHtml(scenario.title)}</h3>
      <p><b>Problem:</b> ${escapeHtml(scenario.narrative.problem)}</p>
      <p><b>Export:</b> ${escapeHtml(scenario.narrative.export)}</p>
    </article>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AIPC Guided Onboarding — ${escapeHtml(model.policy.policyName)}</title>
  <style>
    :root { color-scheme: dark; --bg:#070816; --panel:rgba(255,255,255,.075); --line:rgba(255,255,255,.15); --ink:#f8fbff; --muted:#a9b4ca; --cyan:#83f1ff; --violet:#c5a6ff; --green:#a7f5d0; }
    * { box-sizing:border-box; }
    body { margin:0; color:var(--ink); font-family:Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:radial-gradient(circle at 20% 0, rgba(131,241,255,.22), transparent 32%), radial-gradient(circle at 90% 15%, rgba(197,166,255,.2), transparent 34%), linear-gradient(180deg,#070816,#10162b 60%,#070816); }
    main { max-width:1180px; margin:0 auto; padding:42px 22px 72px; }
    .hero { border:1px solid var(--line); border-radius:34px; padding:34px; background:linear-gradient(135deg, rgba(255,255,255,.11), rgba(255,255,255,.035)); box-shadow:0 28px 100px rgba(0,0,0,.34); }
    .eyebrow, .card span, .demo span { color:var(--muted); text-transform:uppercase; letter-spacing:.18em; font-size:11px; }
    h1 { margin:12px 0 12px; font-size:clamp(38px,6vw,74px); line-height:.92; max-width:900px; }
    h2 { margin-top:42px; }
    p, small { color:var(--muted); line-height:1.6; }
    .grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:16px; }
    .demo-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; }
    .card, .demo, li { border:1px solid var(--line); border-radius:24px; padding:18px; background:var(--panel); backdrop-filter:blur(18px); }
    ul { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; padding:0; list-style:none; }
    .badge { display:inline-flex; padding:8px 12px; border-radius:999px; border:1px solid rgba(131,241,255,.35); color:var(--green); background:rgba(131,241,255,.08); }
    @media (max-width:860px){ .grid,.demo-grid,ul { grid-template-columns:1fr; } .hero{padding:24px;} }
  </style>
</head>
<body>
  <main>
    <section class="hero">
      <div class="eyebrow">AIPC Guided Onboarding • ${escapeHtml(model.policy.stage)}</div>
      <h1>Self-explaining agent governance for every reviewer.</h1>
      <p>${escapeHtml(model.buyerMode.limitationNote)}</p>
      <span class="badge">${model.readiness.tourCount} tours • ${model.readiness.demoScenarioCount} demos • ${model.readiness.status}</span>
    </section>
    <h2>Persona routes</h2>
    <section class="grid">${personas}</section>
    <h2>First-run checklist</h2>
    <ul>${checklist}</ul>
    <h2>Demo scenarios</h2>
    <section class="demo-grid">${demos}</section>
  </main>
</body>
</html>`;
}

function buildPersonaRoutes(): OnboardingPersonaRoute[] {
  return [
    {
      id: 'ciso',
      label: 'CISO / Security',
      headline: 'See what agents can do before they act.',
      goal: 'Review permissions, risky paths, MCP tools, blast radius and attack simulation results.',
      startScreen: 'agent_graph',
      recommendedDurationMinutes: 12,
      primaryQuestions: ['Which agents can invoke dangerous tools?', 'Where can data leave the system?', 'Which controls block the worst path?'],
      firstThreeClicks: ['Open Agent Graph', 'Inspect critical risk paths', 'Run Blast Radius comparison'],
      exportsToGenerate: ['graph-risk-review.md', 'blast-radius-report.md', 'attack-simulation-report.md'],
      sensitiveInternalsVisible: true
    },
    {
      id: 'legal_compliance',
      label: 'Legal / Compliance',
      headline: 'Turn technical controls into reviewable evidence.',
      goal: 'Inspect framework mappings, evidence requirements, gaps, limitation notes and persona packets.',
      startScreen: 'compliance_matrix',
      recommendedDurationMinutes: 10,
      primaryQuestions: ['Which frameworks are mapped?', 'Which claims have evidence?', 'What remains a legal/audit boundary?'],
      firstThreeClicks: ['Open Compliance Matrix', 'Filter missing evidence', 'Export Legal/Compliance Packet'],
      exportsToGenerate: ['legal-compliance-packet.md', 'compliance-matrix.json', 'evidence-completeness-score.json'],
      sensitiveInternalsVisible: false
    },
    {
      id: 'platform_engineering',
      label: 'Platform Engineering',
      headline: 'Integrate policy checks into runtime surfaces.',
      goal: 'Review PDP, SDK, webhook, OPA, Kubernetes and MCP integration contracts.',
      startScreen: 'decision_explorer',
      recommendedDurationMinutes: 14,
      primaryQuestions: ['What endpoint decides?', 'How does fail-closed behave?', 'Which artifact feeds deployment?'],
      firstThreeClicks: ['Open Decision Explorer', 'Inspect PDP contract', 'Export Platform Packet'],
      exportsToGenerate: ['platform-engineering-packet.md', 'runtime-fabric-contract.json', 'opa-bundle-index.json'],
      sensitiveInternalsVisible: true
    },
    {
      id: 'product_ai_owner',
      label: 'Product AI Owner',
      headline: 'Ship agents with approvals instead of guesswork.',
      goal: 'Understand policy changes, plan review, rollout state and safe user-facing operation.',
      startScreen: 'plan_review',
      recommendedDurationMinutes: 9,
      primaryQuestions: ['What changed?', 'Who must approve?', 'What user/product risk remains?'],
      firstThreeClicks: ['Open Plan Review', 'Review approval gates', 'Export Buyer Summary'],
      exportsToGenerate: ['plan-summary.md', 'buyer-summary-packet.md', 'demo-scenarios.json'],
      sensitiveInternalsVisible: false
    },
    {
      id: 'buyer_diligence',
      label: 'Buyer / Diligence',
      headline: 'Review the product without founder narration.',
      goal: 'Walk through category thesis, demo path, architecture evidence, runtime proof and known limitations.',
      startScreen: 'evidence_room',
      recommendedDurationMinutes: 15,
      primaryQuestions: ['Is the product real?', 'Can it be transferred?', 'What are its honest limits?'],
      firstThreeClicks: ['Open Evidence Room', 'Read Buyer Summary', 'Open offline review HTML'],
      exportsToGenerate: ['buyer-summary-packet.md', 'offline-review.html', 'guided-onboarding-guide.md'],
      sensitiveInternalsVisible: false
    }
  ];
}

function buildFirstRunChecklist(): FirstRunChecklistItem[] {
  return [
    { id: 'compile_policy', label: 'Compile a policy', whyItMatters: 'Confirms source, diagnostics and artifacts are reproducible.', commandOrScreen: 'aipc compile', completedByArtifact: 'manifest.json', personaIds: ['platform_engineering', 'buyer_diligence'] },
    { id: 'open_graph', label: 'Open Agent Graph', whyItMatters: 'Makes permissions and risky paths visible without oral explanation.', commandOrScreen: 'Agent Graph screen', completedByArtifact: 'graph.mmd', personaIds: ['ciso', 'buyer_diligence'] },
    { id: 'run_blast', label: 'Run blast radius', whyItMatters: 'Turns abstract agent risk into explainable exposure dimensions.', commandOrScreen: 'aipc blast-radius', completedByArtifact: 'blast-radius-report.md', personaIds: ['ciso', 'product_ai_owner'] },
    { id: 'review_compliance', label: 'Review compliance matrix', whyItMatters: 'Separates covered controls, gaps and limitation notes.', commandOrScreen: 'Compliance Matrix screen', completedByArtifact: 'compliance-matrix.json', personaIds: ['legal_compliance', 'buyer_diligence'] },
    { id: 'inspect_decision', label: 'Inspect runtime decision', whyItMatters: 'Shows final effect, approvals, trace and policy hash before action.', commandOrScreen: 'Decision Explorer screen', completedByArtifact: 'decision-trace.json', personaIds: ['platform_engineering', 'ciso'] },
    { id: 'run_attack_sim', label: 'Run attack simulation', whyItMatters: 'Produces evidence for prompt injection, tool misuse and code execution defenses.', commandOrScreen: 'aipc attack-sim', completedByArtifact: 'attack-simulation-report.md', personaIds: ['ciso', 'buyer_diligence'] },
    { id: 'export_evidence_room', label: 'Export Evidence Room', whyItMatters: 'Packages buyer, CISO, legal, platform and regulator views.', commandOrScreen: 'aipc evidence-room', completedByArtifact: 'offline-review.html', personaIds: ['buyer_diligence', 'legal_compliance'] },
    { id: 'finish_tour', label: 'Complete persona tour', whyItMatters: 'Confirms the reviewer can understand the product without founder dependency.', commandOrScreen: 'Guided onboarding', completedByArtifact: 'guided-tours.json', personaIds: ['ciso', 'legal_compliance', 'platform_engineering', 'product_ai_owner', 'buyer_diligence'] }
  ];
}

function buildGuidedTour(persona: OnboardingPersonaRoute, input: GuidedOnboardingInput): GuidedTour {
  const route = routeForPersona(persona.id);
  const steps = route.map((screen, index) => buildTourStep(screen, persona, input, index + 1));
  return {
    id: `${persona.id}_tour`,
    personaId: persona.id,
    title: `${persona.label} guided tour`,
    route,
    estimatedMinutes: persona.recommendedDurationMinutes,
    steps,
    completionCriteria: [
      'All tour steps have been opened.',
      `At least one export has been generated: ${persona.exportsToGenerate[0]}.`,
      'The reviewer acknowledged the known boundary / limitation note.'
    ]
  };
}

function routeForPersona(personaId: OnboardingPersonaId): GuidedTourScreenId[] {
  switch (personaId) {
    case 'ciso': return ['agent_graph', 'blast_radius', 'mcp_tools', 'test_lab', 'evidence_room'];
    case 'legal_compliance': return ['compliance_matrix', 'evidence_room', 'incident_reconstruction', 'registry'];
    case 'platform_engineering': return ['policy_studio', 'decision_explorer', 'mcp_tools', 'registry', 'evidence_room'];
    case 'product_ai_owner': return ['command_center', 'plan_review', 'blast_radius', 'registry', 'evidence_room'];
    case 'buyer_diligence': return ['command_center', 'evidence_room', 'agent_graph', 'blast_radius', 'test_lab'];
  }
}

function buildTourStep(screen: GuidedTourScreenId, persona: OnboardingPersonaRoute, input: GuidedOnboardingInput, order: number): GuidedTourStep {
  const agentCount = input.graph.summary.agentCount;
  const toolCount = input.graph.summary.toolCount;
  const riskLevel = input.blastRadius?.level ?? 'derived_from_graph';
  const screenTitle = screen.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
  const buyerSafe = !persona.sensitiveInternalsVisible || ['command_center', 'agent_graph', 'blast_radius', 'compliance_matrix', 'evidence_room', 'test_lab'].includes(screen);
  return {
    id: `${persona.id}_${order}_${screen}`,
    screen,
    title: `${order}. ${screenTitle}`,
    target: `screen:${screen}`,
    body: `For ${persona.label}, this step explains ${screenTitle} using ${agentCount} agents, ${toolCount} tools and ${riskLevel} risk posture from the current policy.`,
    example: exampleForScreen(screen, input),
    buyerSafe,
    completionSignal: `opened:${screen}:persona:${persona.id}`
  };
}

function exampleForScreen(screen: GuidedTourScreenId, input: GuidedOnboardingInput): string {
  switch (screen) {
    case 'agent_graph': return `Follow ${input.graph.summary.riskPathCount} risk paths from agent to tool/data/action/evidence.`;
    case 'blast_radius': return `Explain residual risk as ${input.blastRadius?.level ?? 'computed'} with contributing controls.`;
    case 'compliance_matrix': return `Review ${input.complianceReport.summary.totalControls} controls and ${input.complianceReport.gapDetails.length} structured gaps.`;
    case 'policy_studio': return `Open AIPL for ${input.manifest.policyName} and inspect diagnostics before emit.`;
    case 'decision_explorer': return 'Inspect a decision trace with final effect, policy hash, approval state and evidence hooks.';
    case 'evidence_room': return 'Generate buyer/CISO/legal/platform/regulator packets and offline review HTML.';
    case 'mcp_tools': return 'Review MCP server trust, tool risk classes and approval requirements before tool call.';
    case 'test_lab': return 'Run policy tests and attack simulations, then export evidence artifacts.';
    case 'registry': return 'Inspect versions, stages, promotion metadata, drift and rollback target.';
    case 'plan_review': return 'Compare semantic delta, risk delta, compliance delta and approval requirements before apply.';
    case 'incident_reconstruction': return 'Rebuild timeline, accountability map and control failure matrix from ledger events.';
    case 'command_center': return 'Start from posture summary, evidence readiness and the next best export.';
  }
}

function buildDemoScenarioBundles(manifest: NormalizedManifest): DemoScenarioBundle[] {
  const policyName = manifest.policyName;
  return [
    scenario('external-email-agent', 'External Email Agent', 'external-email-agent-v1.aipl', 'CISO reviews an agent that drafts or sends external communications.', 'ciso', 'Block external send unless approval and evidence exist.'),
    scenario('finance-approval-agent', 'Finance Approval Agent', 'finance-agent-v1.aipl', 'Product and compliance review financial recommendation and approval gates.', 'product_ai_owner', 'Prove financial actions stay approval-bound.'),
    scenario('support-pii-agent', 'Support PII Agent', 'support-pii-agent-v1.aipl', 'Legal reviews PII access, redaction and retention evidence.', 'legal_compliance', 'Show restricted data access and buyer-safe evidence views.'),
    scenario('hiring-ai-agent', 'Hiring AI Agent', 'hiring-ai-v1.aipl', 'Legal and buyer teams inspect high-risk AI evidence boundaries.', 'buyer_diligence', 'Expose regulatory mapping and limitation notes.'),
    scenario('mcp-tool-agent', 'MCP Tool Agent', 'mcp-tool-governance-v1.aipl', 'Security reviews MCP tool discovery, tool call governance and code-exec blocking.', 'ciso', 'Place AIPC between the agent and dangerous tool calls.'),
    scenario('browser-saas-agent', 'Browser / SaaS Agent', 'browser-saas-agent-v1.aipl', 'Platform reviews SaaS/browser actions, runtime decisions and audit hooks.', 'platform_engineering', 'Connect plan, runtime enforcement and evidence export for SaaS actions.')
  ].map((item) => ({
    ...item,
    description: `${item.description} Current compiled policy context: ${policyName}.`
  }));
}

function scenario(id: string, title: string, policyFile: string, problem: string, persona: OnboardingPersonaId, coreValue: string): DemoScenarioBundle {
  return {
    id,
    title,
    description: problem,
    policyExamplePath: `examples/demo-scenarios/${policyFile}`,
    runtimeInputPath: `examples/demo-scenarios/${id}.runtime-input.json`,
    scenarioPath: `examples/demo-scenarios/${id}.blast-scenario.json`,
    personaIds: [persona, 'buyer_diligence'],
    narrative: {
      id: `${id}_narrative`,
      title,
      persona,
      problem,
      policy: `AIPL declares agent identity, allowed tools/actions, forbidden actions, approvals and evidence requirements for ${title}.`,
      plan: 'Run plan before apply to surface semantic, compliance and blast-radius deltas.',
      enforcement: 'Runtime/PDP or MCP Gateway decides before the agent action executes.',
      evidence: 'Evidence Room exports graph, blast radius, compliance matrix, tests, attack simulation and ledger-ready proof.',
      export: `Generate ${id}/evidence-room/offline-review.html plus persona packet.`
    },
    generatedArtifacts: [
      { id: 'graph', label: 'Permission graph', fileName: 'graph.mmd', purpose: 'Visual path review.' },
      { id: 'blast', label: 'Blast radius report', fileName: 'blast-radius-report.md', purpose: 'Explain worst plausible exposure.' },
      { id: 'compliance', label: 'Compliance matrix', fileName: 'compliance-matrix.json', purpose: 'Map controls and gaps.' },
      { id: 'evidence', label: 'Evidence Room', fileName: 'evidence-room/offline-review.html', purpose: 'Self-guided diligence.' }
    ]
  };
}

function renderTourMarkdown(tour: GuidedTour): string {
  const steps = tour.steps.map((step, index) => `${index + 1}. **${step.title}** (${step.screen})\n   - ${step.body}\n   - Example: ${step.example}\n   - Completion: ${step.completionSignal}`).join('\n');
  return `# ${tour.title}\n\n- Estimated minutes: ${tour.estimatedMinutes}\n- Route: ${tour.route.join(' → ')}\n\n## Steps\n${steps}\n\n## Completion Criteria\n${tour.completionCriteria.map((item) => `- ${item}`).join('\n')}\n`;
}

function renderDemoScenarioMarkdown(scenario: DemoScenarioBundle): string {
  return `# ${scenario.title}\n\n${scenario.description}\n\n## Narrative Card\n- Problem: ${scenario.narrative.problem}\n- Policy: ${scenario.narrative.policy}\n- Plan: ${scenario.narrative.plan}\n- Enforcement: ${scenario.narrative.enforcement}\n- Evidence: ${scenario.narrative.evidence}\n- Export: ${scenario.narrative.export}\n\n## Expected Artifacts\n${scenario.generatedArtifacts.map((artifact) => `- ${artifact.fileName}: ${artifact.purpose}`).join('\n')}\n`;
}

function inferArtifactPurpose(path: string): string {
  if (path.includes('graph')) return 'Permission graph review';
  if (path.includes('blast')) return 'Blast-radius review';
  if (path.includes('compliance')) return 'Compliance matrix review';
  if (path.includes('evidence-room')) return 'Evidence room packet';
  return 'Demo scenario support artifact';
}

function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
