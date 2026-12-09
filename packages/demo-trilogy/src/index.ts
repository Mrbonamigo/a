import { createHash } from 'crypto';
import { type NormalizedManifest } from '../../aipl-ast/src';

export type DemoPersonaId = 'ciso' | 'platform-engineering' | 'legal-buyer';
export type DemoDuration = '3-minute' | '10-minute' | 'deep-dive';

export interface DemoStep {
  id: string;
  title: string;
  routeOrArtifact: string;
  expectedOutcome: string;
  screenshotName: string;
  buyerQuestionAnswered: string;
}

export interface DemoVariant {
  duration: DemoDuration;
  objective: string;
  command: string;
  steps: DemoStep[];
  whatToSay: string[];
  whatNotToClaim: string[];
  resetSteps: string[];
}

export interface DemoPersona {
  id: DemoPersonaId;
  title: string;
  buyerLens: string;
  proofArtifacts: string[];
  variants: DemoVariant[];
}

export interface DemoTrilogyPackage {
  schemaVersion: 'aipc.demo-trilogy.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  packageHash: string;
  personas: DemoPersona[];
  sharedSetup: string[];
  screenshotChecklist: Array<{ persona: DemoPersonaId; screenshotName: string; routeOrArtifact: string }>;
  claimGuardrails: string[];
}

export function buildDemoTrilogyPackage(manifest: NormalizedManifest): DemoTrilogyPackage {
  const personas: DemoPersona[] = [buildCisoDemo(), buildPlatformDemo(), buildLegalBuyerDemo()];
  const screenshotChecklist = personas.flatMap((persona) => persona.variants[0]?.steps.map((step) => ({ persona: persona.id, screenshotName: step.screenshotName, routeOrArtifact: step.routeOrArtifact })) ?? []);
  const packageHash = `sha256:${hashJson({ policy: manifest.policyName, version: manifest.version, personas: personas.map((item) => item.id) })}`;
  return {
    schemaVersion: 'aipc.demo-trilogy.v1',
    generatedAt: new Date().toISOString(),
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    packageHash,
    personas,
    sharedSetup: [
      'npm run seed:demo',
      'npm run dev:api',
      'npm run command-center:web',
      'npm run mcp-gateway:demo',
      'npm run observability:demo'
    ],
    screenshotChecklist,
    claimGuardrails: [
      'Do not claim penetration testing, certification, regulatory approval, or official Microsoft/AgentID compatibility.',
      'Describe runtime, MCP, K8s, SIEM, and identity surfaces as demo-ready or integration-ready unless separately validated in a buyer environment.',
      'Do not expose unrelated portfolio materials.',
      'Use evidence, test reports, screenshots, and checksums instead of founder narration.'
    ]
  };
}

export function renderDemoTrilogyMarkdown(pkg: DemoTrilogyPackage): string {
  const personaSections = pkg.personas.map((persona) => {
    const variants = persona.variants.map((variant) => {
      const steps = variant.steps.map((step, index) => `${index + 1}. **${step.title}** — ${step.expectedOutcome}\n   - Open: \`${step.routeOrArtifact}\`\n   - Screenshot: \`${step.screenshotName}\`\n   - Buyer question answered: ${step.buyerQuestionAnswered}`).join('\n');
      return `### ${variant.duration}\n\nObjective: ${variant.objective}\n\nCommand: \`${variant.command}\`\n\n${steps}\n\n**What to say**\n\n${variant.whatToSay.map((item) => `- ${item}`).join('\n')}\n\n**What not to claim**\n\n${variant.whatNotToClaim.map((item) => `- ${item}`).join('\n')}\n\n**Reset**\n\n${variant.resetSteps.map((item) => `- ${item}`).join('\n')}`;
    }).join('\n\n');
    return `## ${persona.title}\n\nBuyer lens: ${persona.buyerLens}\n\nProof artifacts:\n\n${persona.proofArtifacts.map((item) => `- ${item}`).join('\n')}\n\n${variants}`;
  }).join('\n\n');
  return `# AIPC Premium Demo Trilogy\n\nPolicy: ${pkg.policyName}@${pkg.policyVersion}\n\nPackage hash: ${pkg.packageHash}\n\n## Shared setup\n\n${pkg.sharedSetup.map((item) => `- \`${item}\``).join('\n')}\n\n## Claim guardrails\n\n${pkg.claimGuardrails.map((item) => `- ${item}`).join('\n')}\n\n${personaSections}\n`;
}

function buildCisoDemo(): DemoPersona {
  return {
    id: 'ciso',
    title: 'CISO demo — unsafe MCP tool-call governed and evidenced',
    buyerLens: 'Does AIPC prevent high-risk agent actions and produce security-review evidence instead of only dashboard visibility?',
    proofArtifacts: [
      'release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json',
      'release/security/security-posture-summary.md',
      'release/demo-artifacts/observability/siem-generic-jsonl.jsonl',
      'release/demo-artifacts/observability/incident-reconstruction-report.md'
    ],
    variants: buildVariants('ciso', [
      step('ciso-01', 'Open MCP Tools', '/mcp-tools', 'Risk classes and trust state are visible from actual gateway events.', 'ciso-mcp-tools.png', 'Can the buyer see governed tool-call behavior?'),
      step('ciso-02', 'Run unsafe tool-call', 'release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json', 'Code execution and PII export scenarios are denied or approval-gated.', 'ciso-denied-tool-call.png', 'Does the product fail safely on high-risk tools?'),
      step('ciso-03', 'Open security posture', 'release/security/security-posture-summary.md', 'Fail-closed, RBAC, redaction, secret scan and evidence controls are summarized.', 'ciso-security-posture.png', 'Can CISO diligence inspect controls quickly?'),
      step('ciso-04', 'Export SIEM evidence', 'release/demo-artifacts/observability/siem-generic-jsonl.jsonl', 'SOC-ready events preserve trace id, policy hash and final effect without raw payloads.', 'ciso-siem-export.png', 'Can security teams ingest the evidence later?')
    ])
  };
}

function buildPlatformDemo(): DemoPersona {
  return {
    id: 'platform-engineering',
    title: 'Platform Engineering demo — edit, validate, plan, apply, drift and rollback path',
    buyerLens: 'Can platform teams treat AIPL as governed infrastructure-as-code for agent behavior?',
    proofArtifacts: [
      'docs/language/AIPL-SPEC-v1.0.md',
      'release/exports/sample-targets/target-registry.json',
      'release/demo-artifacts/runtime-e2e/runtime-e2e-report.json',
      'openapi/aipc-control-plane-api.json'
    ],
    variants: buildVariants('platform-engineering', [
      step('platform-01', 'Open Policy Studio', '/policy-studio', 'AIPL source, diagnostics, validation and compiler hooks are visible.', 'platform-policy-studio.png', 'Can engineers review policy as code?'),
      step('platform-02', 'Open Plan Review', '/plan-review', 'Before/after risk delta, approval gates and rollback target are visible.', 'platform-plan-review.png', 'Can changes be reviewed before enforcement?'),
      step('platform-03', 'Open Runtime E2E report', 'release/demo-artifacts/runtime-e2e/runtime-e2e-report.md', 'PDP, MCP Gateway, K8s admission and webhook surfaces connect to one policy identity.', 'platform-runtime-e2e.png', 'Does AIPC bind to real enforcement surfaces?'),
      step('platform-04', 'Open compiler target matrix', 'docs/interop/target-matrix.md', 'OPA/Rego, Cedar, MCP policy, K8s and runtime JSON exports are positioned with limitations.', 'platform-target-matrix.png', 'Can it sit upstream of multiple runtimes?')
    ])
  };
}

function buildLegalBuyerDemo(): DemoPersona {
  return {
    id: 'legal-buyer',
    title: 'Legal/Buyer demo — decision trace, redaction and evidence packet review',
    buyerLens: 'Can non-engineering diligence understand what happened, what was proven and what remains buyer-specific?',
    proofArtifacts: [
      'docs/manuals/AIPC-Limitations-and-Responsibilities.md',
      'release/demo-artifacts/observability/incident-reconstruction-report.md',
      'release/demo-artifacts/demo-trilogy/demo-trilogy-package.json',
      '.artifacts/command-center-v2/evidence-room/buyer-summary-packet.md'
    ],
    variants: buildVariants('legal-buyer', [
      step('legal-01', 'Open Evidence Room', '/evidence-room', 'Buyer-safe export cards separate CISO, legal, platform, regulator and buyer packets.', 'legal-evidence-room.png', 'Can buyer diligence review without raw sensitive payloads?'),
      step('legal-02', 'Open incident timeline', 'release/demo-artifacts/observability/incident-reconstruction-report.md', 'Timeline explains policy state, decision, ledger hash and limitations.', 'legal-incident-timeline.png', 'Can legal/commercial review follow the evidence chain?'),
      step('legal-03', 'Open limitations note', 'docs/manuals/AIPC-Limitations-and-Responsibilities.md', 'Boundaries around certification, legal advice and buyer integrations are explicit.', 'legal-limitations.png', 'Are claims controlled and trustworthy?'),
      step('legal-04', 'Open buyer packet', '.artifacts/command-center-v2/evidence-room/buyer-summary-packet.md', 'Summary packet shows reviewable artifact without exposing unrelated material.', 'legal-buyer-packet.png', 'Can the asset be reviewed with zero founder dependency?')
    ])
  };
}

function buildVariants(persona: DemoPersonaId, steps: DemoStep[]): DemoVariant[] {
  return [
    {
      duration: '3-minute',
      objective: 'Show the single highest-signal proof path with no source-code dependency.',
      command: persona === 'ciso' ? 'npm run mcp-gateway:demo' : persona === 'platform-engineering' ? 'npm run demo:runtime-e2e' : 'npm run observability:demo',
      steps: steps.slice(0, 3),
      whatToSay: [
        'AIPC defines governance intent, evaluates action risk, enforces decisions and emits proof-grade artifacts.',
        'This demo uses seeded evidence and reproducible commands so reviewers can rerun it without founder narration.'
      ],
      whatNotToClaim: standardDoNotClaim(),
      resetSteps: ['npm run seed:demo', 'npm run docker:reset']
    },
    {
      duration: '10-minute',
      objective: 'Show complete persona journey from policy/evidence to decision output and export packet.',
      command: 'npm run demo:trilogy',
      steps,
      whatToSay: [
        'The same policy identity appears across UI, API, runtime decision, trace, ledger and export artifacts.',
        'Where integration is buyer-specific, the demo labels it as an adapter/contract rather than pretending production binding is already complete.'
      ],
      whatNotToClaim: standardDoNotClaim(),
      resetSteps: ['npm run seed:demo', 'npm run demo:runtime-e2e', 'npm run observability:demo']
    },
    {
      duration: 'deep-dive',
      objective: 'Let technical, security and buyer reviewers inspect source, generated artifacts, tests and limitations.',
      command: 'npm test && npm run release:test-report && npm run demo:trilogy',
      steps: [...steps, step(`${persona}-deep-test`, 'Open test matrix', 'release/test-results/test-matrix.md', 'Reviewer can map product claims to tests and generated artifacts.', `${persona}-test-matrix.png`, 'Are buyer-facing claims backed by deterministic validation?')],
      whatToSay: [
        'This path is for diligence, not stage theater: tests, docs, exports and generated artifacts should line up.',
        'AIPC is standard-capable, but the demo does not depend on market standardization to be valuable.'
      ],
      whatNotToClaim: standardDoNotClaim(),
      resetSteps: ['npm run docker:reset', 'npm run seed:demo', 'npm run demo:trilogy']
    }
  ];
}

function step(id: string, title: string, routeOrArtifact: string, expectedOutcome: string, screenshotName: string, buyerQuestionAnswered: string): DemoStep {
  return { id, title, routeOrArtifact, expectedOutcome, screenshotName, buyerQuestionAnswered };
}

function standardDoNotClaim(): string[] {
  return [
    'Do not claim certification, legal conclusion, production penetration testing, or regulatory approval.',
    'Do not claim official third-party compatibility unless separately verified.',
    'Do not imply buyer environment integrations are already deployed when they are adapter-ready or demo-ready.'
  ];
}

function hashJson(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}
