import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';

export type OnboardingPersonaV2Id = 'ciso' | 'platform' | 'legal' | 'buyer';
export type OnboardingActionKind = 'open_screen' | 'run_validation' | 'open_plan' | 'inspect_graph' | 'export_packet' | 'acknowledge_limit' | 'reset_demo';
export type OnboardingScreenId =
  | 'command-center'
  | 'policy-studio'
  | 'agent-graph'
  | 'plan-review'
  | 'blast-radius'
  | 'compliance-matrix'
  | 'decision-explorer'
  | 'evidence-room'
  | 'registry'
  | 'test-lab'
  | 'mcp-tools';

export interface ProductOnboardingAction {
  id: string;
  kind: OnboardingActionKind;
  label: string;
  description: string;
  commandOrRoute: string;
  safeInBuyerMode: boolean;
  producesArtifact?: string;
}

export interface ProductOnboardingStep {
  id: string;
  screen: OnboardingScreenId;
  title: string;
  proves: string;
  inspect: string[];
  buttonExplanations: Array<{ label: string; meaning: string; buyerSafe: boolean }>;
  whyThisMatters: string;
  actions: ProductOnboardingAction[];
  completionSignal: string;
}

export interface ProductOnboardingPersonaFlow {
  id: OnboardingPersonaV2Id;
  label: string;
  mission: string;
  reviewerQuestions: string[];
  route: OnboardingScreenId[];
  steps: ProductOnboardingStep[];
  completionChecklist: string[];
  resetAction: ProductOnboardingAction;
}

export interface ProductOnboardingModelV2 {
  schemaVersion: 'aipc.guided-onboarding-product.v2';
  generatedAt: string;
  product: 'AIPC';
  policyName: string;
  mode: 'demo-safe' | 'buyer-safe';
  personaFlows: ProductOnboardingPersonaFlow[];
  screenCoverage: Array<{ screen: OnboardingScreenId; coveredByPersonas: OnboardingPersonaV2Id[]; status: 'covered' | 'missing' }>;
  buyerSafety: {
    mutationActionsHidden: boolean;
    rawPromptsHidden: boolean;
    secretsHidden: boolean;
    rawPayloadsHidden: boolean;
    defaultExportRedactionProfile: 'buyer_safe';
  };
  replay: {
    resetKey: string;
    localStateKeys: string[];
    restartRoute: string;
  };
  readiness: {
    status: 'ready' | 'needs_review';
    flowCount: number;
    coveredScreens: number;
    safeActionCount: number;
    limitationAcknowledgementRequired: boolean;
  };
}

export interface ProductOnboardingInput {
  policyName: string;
  generatedAt?: string;
  mode?: 'demo-safe' | 'buyer-safe';
}

const CRITICAL_SCREENS: OnboardingScreenId[] = [
  'command-center',
  'policy-studio',
  'agent-graph',
  'plan-review',
  'blast-radius',
  'compliance-matrix',
  'decision-explorer',
  'evidence-room',
  'registry',
  'test-lab',
  'mcp-tools'
];

const PERSONA_ROUTES: Record<OnboardingPersonaV2Id, OnboardingScreenId[]> = {
  ciso: ['command-center', 'agent-graph', 'mcp-tools', 'blast-radius', 'test-lab', 'evidence-room'],
  platform: ['command-center', 'policy-studio', 'plan-review', 'decision-explorer', 'registry', 'mcp-tools'],
  legal: ['command-center', 'compliance-matrix', 'decision-explorer', 'evidence-room', 'registry'],
  buyer: ['command-center', 'evidence-room', 'agent-graph', 'blast-radius', 'compliance-matrix', 'test-lab']
};

const PERSONA_LABELS: Record<OnboardingPersonaV2Id, string> = {
  ciso: 'CISO / Security reviewer',
  platform: 'Platform Engineering reviewer',
  legal: 'Legal / Compliance reviewer',
  buyer: 'Buyer diligence viewer'
};

const PERSONA_MISSIONS: Record<OnboardingPersonaV2Id, string> = {
  ciso: 'Understand agent permissions, risky tool calls, fail-closed behavior, attack simulations and buyer-safe evidence without opening raw payloads.',
  platform: 'Understand how AIPL changes move through validation, plan, apply, runtime decisions, drift detection, registry state and integration contracts.',
  legal: 'Understand how AIPC separates technical evidence, compliance mappings, limitation notes and redacted buyer exports.',
  buyer: 'Review the asset independently through guided screens, proof artifacts, demos and known limitations without relying on founder narration.'
};

const PERSONA_QUESTIONS: Record<OnboardingPersonaV2Id, string[]> = {
  ciso: [
    'Which agents can reach high-risk tools?',
    'What fails closed when policy or PDP state is unavailable?',
    'Can the product prove redacted evidence without leaking secrets?'
  ],
  platform: [
    'What changes before a policy is applied?',
    'Which endpoint or adapter decides runtime action?',
    'How do rollback, drift and registry state stay inspectable?'
  ],
  legal: [
    'Which controls are supported by evidence?',
    'Which claims remain limitations rather than legal conclusions?',
    'Which exports are safe for non-technical review?'
  ],
  buyer: [
    'Is this a runnable product surface or only documentation?',
    'Can the buyer review it without founder explanation?',
    'What is demo-ready, integration-ready and buyer-specific?'
  ]
};

export function buildProductOnboardingModelV2(input: ProductOnboardingInput): ProductOnboardingModelV2 {
  const flows = (Object.keys(PERSONA_ROUTES) as OnboardingPersonaV2Id[]).map((personaId) => buildPersonaFlow(personaId));
  const screenCoverage = CRITICAL_SCREENS.map((screen) => {
    const coveredByPersonas = flows.filter((flow) => flow.route.includes(screen)).map((flow) => flow.id);
    return { screen, coveredByPersonas, status: coveredByPersonas.length > 0 ? 'covered' as const : 'missing' as const };
  });
  const safeActionCount = flows.flatMap((flow) => flow.steps).flatMap((step) => step.actions).filter((action) => action.safeInBuyerMode).length;
  const coveredScreens = screenCoverage.filter((item) => item.status === 'covered').length;

  return {
    schemaVersion: 'aipc.guided-onboarding-product.v2',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    product: 'AIPC',
    policyName: input.policyName,
    mode: input.mode ?? 'buyer-safe',
    personaFlows: flows,
    screenCoverage,
    buyerSafety: {
      mutationActionsHidden: true,
      rawPromptsHidden: true,
      secretsHidden: true,
      rawPayloadsHidden: true,
      defaultExportRedactionProfile: 'buyer_safe'
    },
    replay: {
      resetKey: 'aipc:onboarding:v2:reset',
      localStateKeys: ['aipc:onboarding:v2:completedSteps', 'aipc:onboarding:v2:persona', 'aipc:onboarding:v2:lastExport'],
      restartRoute: '/command-center?onboarding=restart'
    },
    readiness: {
      status: coveredScreens === CRITICAL_SCREENS.length && safeActionCount >= 20 ? 'ready' : 'needs_review',
      flowCount: flows.length,
      coveredScreens,
      safeActionCount,
      limitationAcknowledgementRequired: true
    }
  };
}

export function writeProductOnboardingArtifacts(model: ProductOnboardingModelV2, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (relativePath: string, body: string): void => {
    const filePath = join(outDir, relativePath);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
    written.push(filePath);
  };

  write('guided-onboarding-product-v2.json', JSON.stringify(model, null, 2));
  write('guided-onboarding-product-guide.md', renderProductOnboardingMarkdown(model));
  write('guided-onboarding-product-preview.html', renderProductOnboardingHtml(model));
  for (const flow of model.personaFlows) {
    write(`flows/${flow.id}.json`, JSON.stringify(flow, null, 2));
    write(`flows/${flow.id}.md`, renderPersonaFlowMarkdown(flow));
  }
  write('screens/screen-coverage.json', JSON.stringify(model.screenCoverage, null, 2));
  write('screens/screen-coverage.md', renderScreenCoverageMarkdown(model));
  return written;
}

export function renderProductOnboardingMarkdown(model: ProductOnboardingModelV2): string {
  const flows = model.personaFlows.map((flow) => `- **${flow.label}**: ${flow.mission}\n  - Route: ${flow.route.join(' → ')}\n  - Completion: ${flow.completionChecklist.join('; ')}`).join('\n');
  return `# AIPC Guided Onboarding as Product\n\nGenerated: ${model.generatedAt}\nPolicy: ${model.policyName}\nMode: ${model.mode}\n\n## Purpose\nThis guide turns onboarding into a product surface: role-specific review paths, screen explanations, safe demo actions, reset/replay behavior and buyer-safe export boundaries.\n\n## Persona flows\n${flows}\n\n## Buyer safety\n- Mutation actions hidden: ${model.buyerSafety.mutationActionsHidden}\n- Raw prompts hidden: ${model.buyerSafety.rawPromptsHidden}\n- Secrets hidden: ${model.buyerSafety.secretsHidden}\n- Raw payloads hidden: ${model.buyerSafety.rawPayloadsHidden}\n- Default export redaction profile: ${model.buyerSafety.defaultExportRedactionProfile}\n\n## Replay\n- Restart route: ${model.replay.restartRoute}\n- Reset key: ${model.replay.resetKey}\n\n## Readiness\n- Status: ${model.readiness.status}\n- Persona flows: ${model.readiness.flowCount}\n- Covered screens: ${model.readiness.coveredScreens}\n- Buyer-safe actions: ${model.readiness.safeActionCount}\n`;
}

export function renderPersonaFlowMarkdown(flow: ProductOnboardingPersonaFlow): string {
  const questions = flow.reviewerQuestions.map((question) => `- ${question}`).join('\n');
  const steps = flow.steps.map((step) => {
    const actions = step.actions.map((action) => `  - ${action.label}: ${action.description} (${action.commandOrRoute})`).join('\n');
    const buttons = step.buttonExplanations.map((button) => `  - ${button.label}: ${button.meaning}`).join('\n');
    return `### ${step.title}\n- Screen: ${step.screen}\n- Proves: ${step.proves}\n- Why this matters: ${step.whyThisMatters}\n- Inspect:\n${step.inspect.map((item) => `  - ${item}`).join('\n')}\n- Buttons/actions explained:\n${buttons}\n- Safe actions:\n${actions}`;
  }).join('\n\n');
  return `# ${flow.label}\n\n${flow.mission}\n\n## Reviewer questions\n${questions}\n\n## Route\n${flow.route.join(' → ')}\n\n## Steps\n${steps}\n\n## Completion checklist\n${flow.completionChecklist.map((item) => `- [ ] ${item}`).join('\n')}\n\n## Reset/replay\n- ${flow.resetAction.label}: ${flow.resetAction.description}\n`;
}

export function renderScreenCoverageMarkdown(model: ProductOnboardingModelV2): string {
  return `# Guided Onboarding Screen Coverage\n\n| Screen | Status | Personas |\n|---|---|---|\n${model.screenCoverage.map((item) => `| ${item.screen} | ${item.status} | ${item.coveredByPersonas.join(', ')} |`).join('\n')}\n`;
}

export function renderProductOnboardingHtml(model: ProductOnboardingModelV2): string {
  const flowCards = model.personaFlows.map((flow) => `
    <article class="card">
      <div class="eyebrow">${escapeHtml(flow.id)}</div>
      <h2>${escapeHtml(flow.label)}</h2>
      <p>${escapeHtml(flow.mission)}</p>
      <ol>${flow.route.map((screen) => `<li>${escapeHtml(screen)}</li>`).join('')}</ol>
    </article>`).join('\n');
  const coverage = model.screenCoverage.map((item) => `<tr><td>${escapeHtml(item.screen)}</td><td>${escapeHtml(item.status)}</td><td>${escapeHtml(item.coveredByPersonas.join(', '))}</td></tr>`).join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AIPC Guided Onboarding Product</title>
<style>
:root{color-scheme:dark;--bg:#070816;--panel:rgba(255,255,255,.075);--line:rgba(255,255,255,.16);--ink:#f8fbff;--muted:#aab4c7;--a:#8ee8ff;--b:#c9adff;}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 12% 0,rgba(142,232,255,.24),transparent 34%),radial-gradient(circle at 90% 10%,rgba(201,173,255,.2),transparent 32%),linear-gradient(180deg,#070816,#11172c 70%,#070816);font-family:Inter,ui-sans-serif,system-ui,sans-serif;color:var(--ink)}
main{max-width:1180px;margin:0 auto;padding:44px 22px 72px}.hero,.card{border:1px solid var(--line);background:linear-gradient(135deg,rgba(255,255,255,.11),rgba(255,255,255,.04));border-radius:30px;padding:26px;box-shadow:0 24px 90px rgba(0,0,0,.32)}
h1{font-size:clamp(42px,7vw,82px);line-height:.9;margin:10px 0 16px}.eyebrow{letter-spacing:.18em;text-transform:uppercase;color:var(--muted);font-size:11px}p,td,li{color:var(--muted);line-height:1.6}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:20px}table{width:100%;border-collapse:collapse;margin-top:18px}td,th{border:1px solid var(--line);padding:10px;text-align:left}th{color:var(--a)}.badge{display:inline-flex;border:1px solid rgba(142,232,255,.4);border-radius:999px;padding:8px 12px;color:var(--a)}@media(max-width:840px){.grid{grid-template-columns:1fr}.hero,.card{padding:20px}}
</style>
</head>
<body><main>
<section class="hero"><div class="eyebrow">AIPC onboarding product v2</div><h1>Review paths that explain the control plane.</h1><p>Policy ${escapeHtml(model.policyName)} • ${escapeHtml(model.mode)} • ${escapeHtml(model.readiness.status)}</p><span class="badge">${model.readiness.flowCount} flows • ${model.readiness.coveredScreens} screens • ${model.readiness.safeActionCount} safe actions</span></section>
<section class="grid">${flowCards}</section>
<h2>Screen coverage</h2><table><thead><tr><th>Screen</th><th>Status</th><th>Personas</th></tr></thead><tbody>${coverage}</tbody></table>
</main></body></html>`;
}

function buildPersonaFlow(personaId: OnboardingPersonaV2Id): ProductOnboardingPersonaFlow {
  const route = PERSONA_ROUTES[personaId];
  return {
    id: personaId,
    label: PERSONA_LABELS[personaId],
    mission: PERSONA_MISSIONS[personaId],
    reviewerQuestions: PERSONA_QUESTIONS[personaId],
    route,
    steps: route.map((screen, index) => buildStep(personaId, screen, index + 1)),
    completionChecklist: [
      'Reviewer opened each screen in the route.',
      'Reviewer ran at least one safe demo action.',
      'Reviewer exported one persona packet or evidence bundle.',
      'Reviewer acknowledged limitations and buyer-specific integration boundaries.'
    ],
    resetAction: {
      id: `${personaId}_reset`,
      kind: 'reset_demo',
      label: 'Reset this onboarding flow',
      description: 'Clears local completion state and returns the reviewer to the first route screen.',
      commandOrRoute: `/command-center?persona=${personaId}&onboarding=restart`,
      safeInBuyerMode: true
    }
  };
}

function buildStep(personaId: OnboardingPersonaV2Id, screen: OnboardingScreenId, order: number): ProductOnboardingStep {
  const buttonExplanations = buildButtonExplanations(screen);
  const actions = buildActions(personaId, screen);
  return {
    id: `${personaId}_${order}_${screen}`,
    screen,
    title: `${order}. ${titleCase(screen)}`,
    proves: proofForScreen(screen),
    inspect: inspectList(screen),
    buttonExplanations,
    whyThisMatters: whyMatters(screen),
    actions,
    completionSignal: `aipc:onboarding:v2:${personaId}:${screen}:completed`
  };
}

function buildActions(personaId: OnboardingPersonaV2Id, screen: OnboardingScreenId): ProductOnboardingAction[] {
  const route = `/${screen}?persona=${personaId}`;
  const base: ProductOnboardingAction[] = [
    {
      id: `${personaId}_${screen}_open`,
      kind: 'open_screen',
      label: `Open ${titleCase(screen)}`,
      description: 'Navigates to the screen with persona-specific callouts enabled.',
      commandOrRoute: route,
      safeInBuyerMode: true
    },
    {
      id: `${personaId}_${screen}_ack_limit`,
      kind: 'acknowledge_limit',
      label: 'Acknowledge boundary note',
      description: 'Confirms the reviewer saw demo/integration/certification limitations before export.',
      commandOrRoute: `${route}&ack=limitations`,
      safeInBuyerMode: true
    }
  ];

  if (screen === 'policy-studio') {
    base.push({ id: `${personaId}_${screen}_validate`, kind: 'run_validation', label: 'Run validation', description: 'Runs AIPL validation and shows diagnostics without applying a policy.', commandOrRoute: 'POST /v1/policies/:name/validate', safeInBuyerMode: true, producesArtifact: 'policy-diagnostics.json' });
  }
  if (screen === 'plan-review') {
    base.push({ id: `${personaId}_${screen}_open_plan`, kind: 'open_plan', label: 'Open latest plan', description: 'Shows semantic delta, risk delta, approval gates and rollback target.', commandOrRoute: 'GET /v1/plans/:id', safeInBuyerMode: true, producesArtifact: 'plan-summary.md' });
  }
  if (screen === 'agent-graph') {
    base.push({ id: `${personaId}_${screen}_inspect_graph`, kind: 'inspect_graph', label: 'Inspect graph path', description: 'Follows agent to tool/data/action/evidence path with risk chips visible.', commandOrRoute: 'GET /v1/command-center/graph', safeInBuyerMode: true, producesArtifact: 'graph-risk-review.md' });
  }
  if (screen === 'evidence-room' || screen === 'compliance-matrix' || screen === 'test-lab') {
    base.push({ id: `${personaId}_${screen}_export`, kind: 'export_packet', label: 'Export buyer-safe packet', description: 'Creates redacted packet with checksum, persona and missing-evidence count.', commandOrRoute: 'POST /v1/evidence/export', safeInBuyerMode: true, producesArtifact: `${personaId}-packet.md` });
  }
  return base;
}

function buildButtonExplanations(screen: OnboardingScreenId): Array<{ label: string; meaning: string; buyerSafe: boolean }> {
  const common = [
    { label: 'Open evidence', meaning: 'Shows generated proof artifacts and checksums for this screen.', buyerSafe: true },
    { label: 'Show limitation', meaning: 'Explains what is demo-ready, integration-ready or buyer-specific.', buyerSafe: true }
  ];
  const byScreen: Partial<Record<OnboardingScreenId, Array<{ label: string; meaning: string; buyerSafe: boolean }>>> = {
    'policy-studio': [{ label: 'Validate', meaning: 'Runs parser/linter diagnostics without mutating policy state.', buyerSafe: true }, { label: 'Compile', meaning: 'Builds target artifacts in demo mode; apply remains hidden for Buyer Viewer.', buyerSafe: false }],
    'plan-review': [{ label: 'Compare', meaning: 'Shows before/after risk and compliance deltas.', buyerSafe: true }, { label: 'Apply', meaning: 'Mutation action reserved for authorized technical roles.', buyerSafe: false }],
    'decision-explorer': [{ label: 'Trace decision', meaning: 'Shows request ID, policy hash, final effect and approval status.', buyerSafe: true }],
    'mcp-tools': [{ label: 'Simulate call', meaning: 'Runs governed tool-call demo and returns allow, deny, approval_required or fail_closed.', buyerSafe: true }]
  };
  return [...(byScreen[screen] ?? []), ...common];
}

function proofForScreen(screen: OnboardingScreenId): string {
  const values: Record<OnboardingScreenId, string> = {
    'command-center': 'AIPC has one navigable cockpit for posture, routes, demos and evidence state.',
    'policy-studio': 'AIPL policy source can be opened, validated and compiled with diagnostics.',
    'agent-graph': 'Agent permissions and tool/data/action paths are explainable as graph evidence.',
    'plan-review': 'Policy changes can be reviewed before apply with risk/compliance deltas.',
    'blast-radius': 'Agent change risk can be simulated and explained before runtime exposure.',
    'compliance-matrix': 'Controls and evidence are mapped without pretending to be certification.',
    'decision-explorer': 'Runtime decisions carry trace, policy hash, effect and approval state.',
    'evidence-room': 'Reviewer-facing exports can be produced with redaction and checksums.',
    'registry': 'Policy versions, promotion state, drift and rollback targets are visible.',
    'test-lab': 'Tests and adversarial scenarios back buyer-facing claims.',
    'mcp-tools': 'Tool-call mediation can be simulated and recorded through executable MCP governance.'
  };
  return values[screen];
}

function inspectList(screen: OnboardingScreenId): string[] {
  const values: Record<OnboardingScreenId, string[]> = {
    'command-center': ['posture summary', 'next best review path', 'persona selector'],
    'policy-studio': ['AIPL source', 'diagnostics', 'compile targets', 'known limitations'],
    'agent-graph': ['agents', 'tools', 'data sources', 'approval edges', 'evidence edges'],
    'plan-review': ['before state', 'after state', 'risk delta', 'rollback target'],
    'blast-radius': ['affected tools', 'data exposure', 'approval friction', 'residual risk'],
    'compliance-matrix': ['framework mapping', 'covered controls', 'gaps', 'evidence references'],
    'decision-explorer': ['request ID', 'trace ID', 'policy version', 'final effect', 'approval status'],
    'evidence-room': ['persona packets', 'redaction profile', 'checksums', 'missing evidence count'],
    'registry': ['policy versions', 'promotion metadata', 'drift flags', 'rollback target'],
    'test-lab': ['policy tests', 'attack scenarios', 'golden outputs', 'test summary'],
    'mcp-tools': ['tool registry', 'risk classes', 'trust status', 'schema drift']
  };
  return values[screen];
}

function whyMatters(screen: OnboardingScreenId): string {
  const values: Record<OnboardingScreenId, string> = {
    'command-center': 'The buyer sees a real operational surface instead of disconnected artifacts.',
    'policy-studio': 'Language and diagnostics are the moat, but only if reviewers can inspect them quickly.',
    'agent-graph': 'Security buyers think in attack paths, not only policy files.',
    'plan-review': 'Governed AI needs change management, not just runtime blocking.',
    'blast-radius': 'Risk simulation makes policy changes reviewable before damage happens.',
    'compliance-matrix': 'Compliance confidence improves when evidence and gaps are both visible.',
    'decision-explorer': 'Runtime trust depends on explainable decisions with durable identifiers.',
    'evidence-room': 'M&A review needs packets that travel without founder narration.',
    'registry': 'Transferability improves when policy lifecycle state is explicit.',
    'test-lab': 'Claims become stronger when tests and adversarial fixtures sit behind them.',
    'mcp-tools': 'MCP tool-call governance is a hot buyer surface and must feel executable.'
  };
  return values[screen];
}

function titleCase(screen: OnboardingScreenId): string {
  return screen.split('-').map((part) => `${part.slice(0, 1).toUpperCase()}${part.slice(1)}`).join(' ');
}

function escapeHtml(value: unknown): string {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
