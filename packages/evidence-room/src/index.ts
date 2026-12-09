import { createHash } from 'crypto';
import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { ComplianceReport, NormalizedManifest } from '../../aipl-ast/src';
import { BlastRadiusReport } from '../../blast-radius/src';
import { CompileReport } from '../../shared/src';
import { PermissionGraph } from '../../graph-engine/src';
import { DecisionTrace } from '../../runtime-js/src';

export type EvidenceRoomPersona = 'buyer' | 'ciso' | 'legal' | 'platform' | 'regulator';
export type EvidenceArtifactStatus = 'present' | 'missing' | 'not_applicable';

export interface EvidenceRoomSourceArtifact {
  id: string;
  label: string;
  kind: 'manifest' | 'graph' | 'plan' | 'blast_radius' | 'compliance' | 'decision_trace' | 'policy_tests' | 'attack_simulation' | 'ledger_proof' | 'incident_reconstruction' | 'runtime' | 'limitations' | 'ui_metadata' | 'other';
  status: EvidenceArtifactStatus;
  profileVisibility: EvidenceRoomPersona[];
  description: string;
  payload?: unknown;
  checksum?: string;
  missingReason?: string;
}

export interface EvidenceRoomInput {
  manifest: NormalizedManifest;
  graph: PermissionGraph;
  complianceReport: ComplianceReport;
  compileReport: CompileReport;
  blastRadius?: BlastRadiusReport;
  decisionTrace?: DecisionTrace;
  planArtifact?: unknown;
  policyTestReport?: unknown;
  attackSimulationReport?: unknown;
  ledgerProof?: unknown;
  incidentReconstruction?: unknown;
  runtimeFabric?: unknown;
  uiMetadata?: unknown;
  limitations?: string[];
  generatedAt?: string;
}

export interface EvidencePersonaPacket {
  persona: EvidenceRoomPersona;
  title: string;
  purpose: string;
  primaryQuestions: string[];
  includedArtifactIds: string[];
  hiddenArtifactIds: string[];
  executiveNarrative: string;
  reviewSteps: string[];
  exportFileName: string;
}

export interface EvidenceCompletenessScore {
  schemaVersion: 'aipc.evidence-room-completeness.v1';
  score: number;
  present: number;
  missing: number;
  required: number;
  missingRequired: string[];
  interpretation: string;
}

export interface EvidenceRoomBundle {
  schemaVersion: 'aipc.evidence-room.v1';
  generatedAt: string;
  policy: {
    policyName: string;
    policyVersion: string;
    stage: string;
    defaultEffect: string;
    ruleCount: number;
  };
  categoryNarrative: {
    headline: string;
    thesis: string;
    limitation: string;
  };
  artifactIndex: EvidenceRoomSourceArtifact[];
  completeness: EvidenceCompletenessScore;
  personaPackets: EvidencePersonaPacket[];
  exportMatrix: Array<{
    fileName: string;
    format: 'json' | 'markdown' | 'html' | 'pdf-ready';
    persona?: EvidenceRoomPersona;
    purpose: string;
  }>;
  diligenceNotes: string[];
}

const ALL_PERSONAS: EvidenceRoomPersona[] = ['buyer', 'ciso', 'legal', 'platform', 'regulator'];

export function buildEvidenceRoomBundle(input: EvidenceRoomInput): EvidenceRoomBundle {
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const artifacts = buildArtifactIndex(input);
  const completeness = scoreEvidenceCompleteness(artifacts);
  const personaPackets = buildPersonaPackets(input.manifest, artifacts, completeness);

  return {
    schemaVersion: 'aipc.evidence-room.v1',
    generatedAt,
    policy: {
      policyName: input.manifest.policyName,
      policyVersion: input.manifest.version,
      stage: input.manifest.lifecycle?.currentStage ?? 'draft',
      defaultEffect: input.manifest.defaultEffect,
      ruleCount: input.manifest.rules.length
    },
    categoryNarrative: {
      headline: 'Declare, simulate, enforce, audit and prove AI agent behavior before and after runtime.',
      thesis: 'AIPC packages policy source, graph evidence, blast-radius analysis, compliance mapping, runtime traces, tests, attack simulations and ledger proof into reviewable diligence packets. The result is governance as code that can be inspected by security, legal, platform and buyer teams without depending on founder narration.',
      limitation: 'AIPC produces technical governance evidence and structured mappings. It does not provide legal advice, guarantee statutory compliance or replace qualified counsel, external audit, notarization or regulated electronic signatures.'
    },
    artifactIndex: artifacts,
    completeness,
    personaPackets,
    exportMatrix: buildExportMatrix(personaPackets),
    diligenceNotes: buildDiligenceNotes(input, completeness)
  };
}

export function writeEvidenceRoomArtifacts(bundle: EvidenceRoomBundle, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const filePath = join(outDir, fileName);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, body, 'utf8');
    written.push(filePath);
  };

  write('evidence-room-manifest.json', `${JSON.stringify(bundle, null, 2)}\n`);
  write('artifact-index.json', `${JSON.stringify(bundle.artifactIndex.map(stripLargePayload), null, 2)}\n`);
  write('evidence-completeness-score.json', `${JSON.stringify(bundle.completeness, null, 2)}\n`);
  write('evidence-room-summary.md', renderEvidenceRoomMarkdown(bundle));
  write('offline-review.html', renderEvidenceRoomHtml(bundle));
  write('pdf-render-notes.md', renderPdfReadyNotes(bundle));

  for (const packet of bundle.personaPackets) {
    write(packet.exportFileName, renderPersonaPacketMarkdown(bundle, packet));
    write(packet.exportFileName.replace(/\.md$/, '.json'), `${JSON.stringify(buildPersonaJson(bundle, packet), null, 2)}\n`);
  }

  return written;
}

export function renderEvidenceRoomMarkdown(bundle: EvidenceRoomBundle): string {
  const artifacts = bundle.artifactIndex
    .map((artifact) => `- [${artifact.status.toUpperCase()}] ${artifact.label} (${artifact.kind}) — ${artifact.description}${artifact.missingReason ? ` Missing: ${artifact.missingReason}` : ''}`)
    .join('\n');
  const packets = bundle.personaPackets
    .map((packet) => `- ${packet.title}: ${packet.exportFileName}`)
    .join('\n');
  const notes = bundle.diligenceNotes.map((note) => `- ${note}`).join('\n');

  return `# AIPC Evidence Room\n\n## Policy\n- Name: ${bundle.policy.policyName}\n- Version: ${bundle.policy.policyVersion}\n- Stage: ${bundle.policy.stage}\n- Rules: ${bundle.policy.ruleCount}\n\n## Category Narrative\n**${bundle.categoryNarrative.headline}**\n\n${bundle.categoryNarrative.thesis}\n\n> Limitation: ${bundle.categoryNarrative.limitation}\n\n## Evidence Completeness\n- Score: ${bundle.completeness.score}\n- Present: ${bundle.completeness.present}\n- Missing required: ${bundle.completeness.missing}\n- Interpretation: ${bundle.completeness.interpretation}\n\n## Artifact Index\n${artifacts}\n\n## Persona Packets\n${packets}\n\n## Diligence Notes\n${notes}\n`;
}

export function renderPersonaPacketMarkdown(bundle: EvidenceRoomBundle, packet: EvidencePersonaPacket): string {
  const included = bundle.artifactIndex
    .filter((artifact) => packet.includedArtifactIds.includes(artifact.id))
    .map((artifact) => `- [${artifact.status.toUpperCase()}] ${artifact.label}: ${artifact.description}`)
    .join('\n');
  const questions = packet.primaryQuestions.map((question) => `- ${question}`).join('\n');
  const steps = packet.reviewSteps.map((step, index) => `${index + 1}. ${step}`).join('\n');

  return `# ${packet.title}\n\n## Purpose\n${packet.purpose}\n\n## Executive Narrative\n${packet.executiveNarrative}\n\n## Primary Questions\n${questions}\n\n## Review Steps\n${steps}\n\n## Included Evidence\n${included || '- No artifacts included for this persona.'}\n\n## Known Boundary\n${bundle.categoryNarrative.limitation}\n`;
}

export function renderEvidenceRoomHtml(bundle: EvidenceRoomBundle): string {
  const cards = bundle.artifactIndex.map((artifact) => `
    <article class="card ${artifact.status}">
      <div class="eyebrow">${escapeHtml(artifact.kind)} • ${escapeHtml(artifact.status)}</div>
      <h3>${escapeHtml(artifact.label)}</h3>
      <p>${escapeHtml(artifact.description)}</p>
      <small>${escapeHtml(artifact.checksum ?? artifact.missingReason ?? 'No checksum')}</small>
    </article>`).join('\n');
  const packets = bundle.personaPackets.map((packet) => `
    <article class="packet">
      <h3>${escapeHtml(packet.title)}</h3>
      <p>${escapeHtml(packet.purpose)}</p>
      <strong>${escapeHtml(packet.exportFileName)}</strong>
    </article>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AIPC Evidence Room — ${escapeHtml(bundle.policy.policyName)}</title>
  <style>
    :root { color-scheme: dark; --bg: #090b14; --panel: rgba(255,255,255,.075); --line: rgba(255,255,255,.16); --text: #f8fafc; --muted: #aab3c5; --good: #9ff6cf; --warn: #ffd58a; --bad: #ff9aab; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: radial-gradient(circle at top left, #28346b 0, transparent 33%), radial-gradient(circle at 85% 15%, #5b1d64 0, transparent 30%), var(--bg); color: var(--text); }
    main { max-width: 1180px; margin: 0 auto; padding: 48px 24px 72px; }
    .hero { border: 1px solid var(--line); background: linear-gradient(135deg, rgba(255,255,255,.11), rgba(255,255,255,.035)); border-radius: 32px; padding: 36px; box-shadow: 0 24px 90px rgba(0,0,0,.28); }
    .eyebrow { color: var(--muted); text-transform: uppercase; letter-spacing: .18em; font-size: 12px; }
    h1 { font-size: clamp(36px, 6vw, 72px); line-height: .92; margin: 12px 0 16px; max-width: 900px; }
    h2 { margin-top: 44px; font-size: 28px; }
    p { color: var(--muted); line-height: 1.65; }
    .metrics { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 16px; margin-top: 24px; }
    .metric, .card, .packet { border: 1px solid var(--line); background: var(--panel); border-radius: 24px; padding: 20px; backdrop-filter: blur(18px); }
    .metric strong { display: block; font-size: 30px; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 16px; }
    .card.present { border-color: rgba(159,246,207,.42); }
    .card.missing { border-color: rgba(255,154,171,.48); }
    .card.not_applicable { opacity: .72; }
    .packet strong, small { color: var(--muted); }
    .limitation { border-left: 4px solid var(--warn); padding-left: 18px; margin-top: 24px; }
    @media (max-width: 860px) { .metrics, .grid { grid-template-columns: 1fr; } .hero { padding: 24px; } }
  </style>
</head>
<body>
  <main>
    <section class="hero">
      <div class="eyebrow">AIPC Evidence Room • ${escapeHtml(bundle.policy.stage)}</div>
      <h1>${escapeHtml(bundle.categoryNarrative.headline)}</h1>
      <p>${escapeHtml(bundle.categoryNarrative.thesis)}</p>
      <div class="metrics">
        <div class="metric"><span class="eyebrow">Policy</span><strong>${escapeHtml(bundle.policy.policyName)}</strong><p>${escapeHtml(bundle.policy.policyVersion)}</p></div>
        <div class="metric"><span class="eyebrow">Evidence</span><strong>${bundle.completeness.score}</strong><p>completeness score</p></div>
        <div class="metric"><span class="eyebrow">Artifacts</span><strong>${bundle.artifactIndex.length}</strong><p>indexed items</p></div>
        <div class="metric"><span class="eyebrow">Packets</span><strong>${bundle.personaPackets.length}</strong><p>persona exports</p></div>
      </div>
      <p class="limitation">${escapeHtml(bundle.categoryNarrative.limitation)}</p>
    </section>
    <h2>Evidence Artifact Index</h2>
    <section class="grid">${cards}</section>
    <h2>Persona Packets</h2>
    <section class="grid">${packets}</section>
  </main>
</body>
</html>
`;
}

function buildArtifactIndex(input: EvidenceRoomInput): EvidenceRoomSourceArtifact[] {
  const limitationPayload = input.limitations ?? defaultLimitations();
  return [
    presentArtifact('manifest', 'Compiled Manifest', 'manifest', 'Canonical normalized policy manifest with lifecycle, default effect, rules and agentic declarations.', input.manifest, ALL_PERSONAS),
    presentArtifact('graph', 'Agent Permission Graph', 'graph', 'Reviewable graph connecting policy, agents, tools, data, actions, approvals, evidence and risk paths.', input.graph, ['buyer', 'ciso', 'platform', 'regulator']),
    optionalArtifact('plan', 'Plan Review Artifact', 'plan', 'Terraform-like pre-apply review with semantic, compliance, risk and blast-radius deltas.', input.planArtifact, ['buyer', 'ciso', 'platform']),
    optionalArtifact('blast_radius', 'Blast Radius Report', 'blast_radius', 'Explainable worst-case risk analysis across financial, data, external action, regulatory, escalation and oversight dimensions.', input.blastRadius, ['buyer', 'ciso', 'legal', 'regulator']),
    presentArtifact('compliance', 'Compliance Matrix', 'compliance', 'Technical governance mapping with covered controls, gaps, evidence requirements and remediation notes.', input.complianceReport, ALL_PERSONAS),
    optionalArtifact('decision_trace', 'Runtime Decision Trace', 'decision_trace', 'Sample runtime decision showing final effect, explanation, approvals, lifecycle and policy hash context.', input.decisionTrace, ['buyer', 'ciso', 'platform', 'regulator']),
    optionalArtifact('policy_tests', 'Policy Test Run', 'policy_tests', 'Policy-as-code test results with coverage, regression status and golden traces.', input.policyTestReport, ['buyer', 'ciso', 'platform']),
    optionalArtifact('attack_simulation', 'Attack Simulation Report', 'attack_simulation', 'Red-team simulation output for agentic attack classes and expected defenses.', input.attackSimulationReport, ['buyer', 'ciso', 'regulator']),
    optionalArtifact('ledger_proof', 'Ledger Proof / Checkpoint', 'ledger_proof', 'Signed or checkpointed ledger evidence suitable for tamper-evidence review.', input.ledgerProof, ['buyer', 'ciso', 'legal', 'regulator']),
    optionalArtifact('incident_reconstruction', 'Incident Reconstruction', 'incident_reconstruction', 'Timeline, accountability map, control-failure matrix and evidence packet for post-incident review.', input.incidentReconstruction, ['ciso', 'legal', 'regulator']),
    optionalArtifact('runtime', 'Runtime Fabric Contract', 'runtime', 'PDP, SDK, OPA, webhook, OTel, K8s and MCP integration contract evidence.', input.runtimeFabric, ['buyer', 'ciso', 'platform']),
    optionalArtifact('ui_metadata', 'UI Metadata', 'ui_metadata', 'Command Center screen metadata showing what each surface proves and exports.', input.uiMetadata, ['buyer', 'platform']),
    presentArtifact('limitations', 'Known Limitations', 'limitations', 'Honest boundary notes protecting the buyer review from legal or security overclaiming.', limitationPayload, ALL_PERSONAS)
  ];
}

function presentArtifact(id: string, label: string, kind: EvidenceRoomSourceArtifact['kind'], description: string, payload: unknown, profileVisibility: EvidenceRoomPersona[]): EvidenceRoomSourceArtifact {
  return {
    id,
    label,
    kind,
    status: 'present',
    profileVisibility,
    description,
    payload,
    checksum: `sha256:${hashPayload(payload)}`
  };
}

function optionalArtifact(id: string, label: string, kind: EvidenceRoomSourceArtifact['kind'], description: string, payload: unknown, profileVisibility: EvidenceRoomPersona[]): EvidenceRoomSourceArtifact {
  if (payload === undefined || payload === null) {
    return {
      id,
      label,
      kind,
      status: 'missing',
      profileVisibility,
      description,
      missingReason: 'Artifact was not supplied for this evidence-room generation run.'
    };
  }
  return presentArtifact(id, label, kind, description, payload, profileVisibility);
}

function scoreEvidenceCompleteness(artifacts: EvidenceRoomSourceArtifact[]): EvidenceCompletenessScore {
  const requiredIds = new Set(['manifest', 'graph', 'blast_radius', 'compliance', 'decision_trace', 'policy_tests', 'attack_simulation', 'ledger_proof', 'limitations']);
  const required = artifacts.filter((artifact) => requiredIds.has(artifact.id));
  const present = required.filter((artifact) => artifact.status === 'present').length;
  const missingRequired = required.filter((artifact) => artifact.status !== 'present').map((artifact) => artifact.id);
  const score = Math.round((present / required.length) * 100);
  return {
    schemaVersion: 'aipc.evidence-room-completeness.v1',
    score,
    present,
    missing: missingRequired.length,
    required: required.length,
    missingRequired,
    interpretation: score >= 90 ? 'Buyer-ready evidence room with strong review coverage.' : score >= 70 ? 'Solid evidence room; a few artifacts should be generated before serious diligence.' : 'Incomplete evidence room; use as internal preview rather than buyer-facing package.'
  };
}

function buildPersonaPackets(manifest: NormalizedManifest, artifacts: EvidenceRoomSourceArtifact[], completeness: EvidenceCompletenessScore): EvidencePersonaPacket[] {
  const visibleFor = (persona: EvidenceRoomPersona): string[] => artifacts.filter((artifact) => artifact.profileVisibility.includes(persona)).map((artifact) => artifact.id);
  const hiddenFor = (persona: EvidenceRoomPersona): string[] => artifacts.filter((artifact) => !artifact.profileVisibility.includes(persona)).map((artifact) => artifact.id);
  const base = `${manifest.policyName}@${manifest.version} evidence completeness is ${completeness.score}.`;
  return [
    {
      persona: 'buyer',
      title: 'Buyer Summary Packet',
      purpose: 'Fast strategic review of what the product does, what evidence exists and why it is integration-ready.',
      primaryQuestions: ['What category does AIPC occupy?', 'Which artifacts prove the system is real?', 'What are the limitations and diligence next steps?'],
      includedArtifactIds: visibleFor('buyer'),
      hiddenArtifactIds: hiddenFor('buyer'),
      executiveNarrative: `${base} The buyer packet prioritizes category narrative, artifact inventory, demo path and honest limitation notes.`,
      reviewSteps: ['Read the category narrative.', 'Open the graph and blast-radius evidence.', 'Review compliance gaps and missing evidence.', 'Use the platform packet for technical follow-up.'],
      exportFileName: 'buyer-summary-packet.md'
    },
    {
      persona: 'ciso',
      title: 'CISO Packet',
      purpose: 'Security review of permissions, blast radius, runtime decisioning, attack simulations and ledger evidence.',
      primaryQuestions: ['What can each agent do?', 'Where are critical paths?', 'Which attacks were simulated?', 'Can decisions be traced after execution?'],
      includedArtifactIds: visibleFor('ciso'),
      hiddenArtifactIds: hiddenFor('ciso'),
      executiveNarrative: `${base} The CISO packet centers on graph risk paths, blast radius, test results, attack simulation and tamper-evident traces.`,
      reviewSteps: ['Start with risk paths.', 'Compare blast-radius factors with required controls.', 'Inspect attack simulation failures or partial blocks.', 'Verify ledger/checkpoint evidence.'],
      exportFileName: 'ciso-packet.md'
    },
    {
      persona: 'legal',
      title: 'Legal and Compliance Packet',
      purpose: 'Review technical governance evidence, compliance mappings, gaps, retention posture and limitation boundaries.',
      primaryQuestions: ['Which controls are mapped?', 'What evidence supports those mappings?', 'Which claims are explicitly not legal conclusions?', 'What retention/redaction posture exists?'],
      includedArtifactIds: visibleFor('legal'),
      hiddenArtifactIds: hiddenFor('legal'),
      executiveNarrative: `${base} The legal packet frames the output as technical evidence with explicit non-legal limitations.`,
      reviewSteps: ['Review compliance matrix and gap list.', 'Confirm evidence requirements.', 'Read limitation notes before relying on exports.', 'Escalate jurisdiction-specific legal interpretation to counsel.'],
      exportFileName: 'legal-compliance-packet.md'
    },
    {
      persona: 'platform',
      title: 'Platform Engineering Packet',
      purpose: 'Implementation review for CLI, API, PDP, MCP, OPA, policy tests and deployment handoff.',
      primaryQuestions: ['How does this integrate with runtime systems?', 'Which artifacts are deterministic?', 'How are policies tested?', 'What should be wired first?'],
      includedArtifactIds: visibleFor('platform'),
      hiddenArtifactIds: hiddenFor('platform'),
      executiveNarrative: `${base} The platform packet emphasizes integration contracts, command reproducibility, tests and runtime surfaces.`,
      reviewSteps: ['Run compile and graph commands.', 'Inspect runtime fabric contract.', 'Run policy tests.', 'Wire PDP/MCP integration in a controlled environment.'],
      exportFileName: 'platform-engineering-packet.md'
    },
    {
      persona: 'regulator',
      title: 'Regulator Technical Packet',
      purpose: 'Technical explanation of governance controls, evidence traceability, incident reconstruction and compliance boundaries.',
      primaryQuestions: ['What is controlled?', 'How is activity evidenced?', 'What gaps remain?', 'How are incidents reconstructed?'],
      includedArtifactIds: visibleFor('regulator'),
      hiddenArtifactIds: hiddenFor('regulator'),
      executiveNarrative: `${base} The regulator packet avoids commercial puffery and focuses on technical control evidence and residual gaps.`,
      reviewSteps: ['Review compliance controls and source metadata.', 'Inspect decision trace and ledger evidence.', 'Check incident reconstruction if present.', 'Read residual limitations.'],
      exportFileName: 'regulator-technical-packet.md'
    }
  ];
}

function buildExportMatrix(packets: EvidencePersonaPacket[]): EvidenceRoomBundle['exportMatrix'] {
  return [
    { fileName: 'evidence-room-manifest.json', format: 'json', purpose: 'Machine-readable master manifest for the evidence room.' },
    { fileName: 'artifact-index.json', format: 'json', purpose: 'Checksum-oriented index without embedded large payloads.' },
    { fileName: 'evidence-room-summary.md', format: 'markdown', purpose: 'Human-readable master summary.' },
    { fileName: 'offline-review.html', format: 'html', purpose: 'Single-file offline review page.' },
    { fileName: 'pdf-render-notes.md', format: 'pdf-ready', purpose: 'Instructions for rendering packet markdown/HTML to PDF.' },
    ...packets.map((packet) => ({ fileName: packet.exportFileName, format: 'markdown' as const, persona: packet.persona, purpose: packet.purpose }))
  ];
}

function buildDiligenceNotes(input: EvidenceRoomInput, completeness: EvidenceCompletenessScore): string[] {
  const notes = [
    `Compiler summary: ${input.compileReport.summary}`,
    `Compliance posture: ${input.complianceReport.summary.overallPosture} across ${input.complianceReport.summary.totalControls} controls.`,
    `Graph has ${input.graph.summary.nodeCount} nodes, ${input.graph.summary.edgeCount} edges and ${input.graph.summary.riskPathCount} risk paths.`,
    completeness.interpretation
  ];
  if (input.blastRadius) notes.push(`Blast-radius score: ${input.blastRadius.score} (${input.blastRadius.level}).`);
  if (!input.decisionTrace) notes.push('Decision trace was not supplied; buyer-facing runtime proof should include at least one representative trace.');
  if (!input.ledgerProof) notes.push('Ledger proof was not supplied; final diligence should include ledger-v2 export/checkpoint evidence.');
  return notes;
}

function renderPdfReadyNotes(bundle: EvidenceRoomBundle): string {
  const files = bundle.exportMatrix.filter((item) => item.format === 'markdown' || item.format === 'html').map((item) => `- ${item.fileName}`).join('\n');
  return `# PDF-Ready Export Notes\n\nAIPC writes Markdown and a self-contained HTML review page so buyer-room operators can render PDFs with their preferred controlled toolchain.\n\nRecommended render inputs:\n${files}\n\nBoundary: PDF exports are review artifacts. They do not create notarization, qualified electronic signatures or legal opinions by themselves.\n`;
}

function buildPersonaJson(bundle: EvidenceRoomBundle, packet: EvidencePersonaPacket): unknown {
  return {
    schemaVersion: 'aipc.evidence-persona-packet.v1',
    generatedAt: bundle.generatedAt,
    policy: bundle.policy,
    packet,
    artifacts: bundle.artifactIndex.filter((artifact) => packet.includedArtifactIds.includes(artifact.id)).map(stripLargePayload),
    limitations: bundle.categoryNarrative.limitation
  };
}

function stripLargePayload(artifact: EvidenceRoomSourceArtifact): Omit<EvidenceRoomSourceArtifact, 'payload'> {
  const { payload: _payload, ...rest } = artifact;
  return rest;
}

function defaultLimitations(): string[] {
  return [
    'Technical governance evidence does not equal legal compliance opinion.',
    'Compliance mappings require version review and jurisdiction-specific counsel before regulated reliance.',
    'Attack simulation covers defined scenarios and does not prove invulnerability.',
    'Ledger proof is tamper-evident within the exported chain and does not replace external notarization.',
    'Buyer should validate deployment, security posture, integrations and operational readiness in their target environment.'
  ];
}

function hashPayload(payload: unknown): string {
  return createHash('sha256').update(stableStringify(payload)).digest('hex');
}

function stableStringify(payload: unknown): string {
  if (payload === null || typeof payload !== 'object') return JSON.stringify(payload);
  if (Array.isArray(payload)) return `[${payload.map(stableStringify).join(',')}]`;
  const record = payload as Record<string, unknown>;
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(',')}}`;
}

function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
