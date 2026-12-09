import {
  ComplianceControlHit,
  ComplianceCoverage,
  ComplianceFramework,
  ComplianceFrameworkSummary,
  ComplianceGap,
  ComplianceRecommendation,
  ComplianceReport,
  ComplianceStatus,
  NormalizedManifest,
  NormalizedRule
} from '../../aipl-ast/src';

export type EvidenceRequirementKind =
  | 'manifest'
  | 'approval'
  | 'audit'
  | 'graph'
  | 'runtime_trace'
  | 'ledger'
  | 'test'
  | 'attack_simulation'
  | 'incident_reconstruction'
  | 'policy_pack';

export type GapSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface FrameworkPackMetadata {
  schemaVersion: 'aipc.framework-pack.v1';
  framework: ComplianceFramework;
  name: string;
  version: string;
  title: string;
  jurisdiction?: string;
  sourceReferences: string[];
  limitationNote: string;
  exportProfiles: Array<'buyer' | 'ciso' | 'legal' | 'regulator' | 'platform'>;
}

export interface EvidenceRequirement {
  id: string;
  kind: EvidenceRequirementKind;
  description: string;
  expectedArtifact: string;
}

export interface FrameworkControlSpec {
  framework: ComplianceFramework;
  controlId: string;
  title: string;
  obligation: string;
  evidenceRequirements: EvidenceRequirement[];
  gapSeverity: GapSeverity;
  remediation: string;
  matcher: (manifest: NormalizedManifest, artifacts?: ComplianceArtifactInventory) => MatcherOutcome;
}

export interface FrameworkPack {
  metadata: FrameworkPackMetadata;
  controls: FrameworkControlSpec[];
}

export interface ComplianceArtifactInventory {
  manifest?: boolean;
  graph?: boolean;
  runtimeTrace?: boolean;
  ledgerProof?: boolean;
  policyTests?: boolean;
  attackSimulation?: boolean;
  incidentReconstruction?: boolean;
  evidenceRoom?: boolean;
}

export interface MatcherOutcome {
  applicable?: boolean;
  matched: boolean;
  rationale?: string;
  contributingRuleNames?: string[];
  coverage?: ComplianceCoverage;
  evidenceArtifacts?: string[];
}

export interface ComplianceMatrixExport {
  schemaVersion: 'aipc.compliance-matrix.v1';
  policyName: string;
  policyVersion: string;
  generatedAt: string;
  controls: ComplianceControlHit[];
  missingEvidence: Array<{
    framework: ComplianceFramework;
    controlId: string;
    title: string;
    missing: string[];
    severity: GapSeverity;
  }>;
  profiles: Array<{
    profile: 'buyer' | 'ciso' | 'legal' | 'regulator' | 'platform';
    recommendedArtifacts: string[];
    warning: string;
  }>;
}

const DEFAULT_ARTIFACTS: ComplianceArtifactInventory = {
  manifest: true,
  graph: true,
  runtimeTrace: false,
  ledgerProof: false,
  policyTests: false,
  attackSimulation: false,
  incidentReconstruction: false,
  evidenceRoom: false
};

const CONTROL_PACKS: FrameworkPack[] = [
  createPack('EU_AI_ACT', 'eu-ai-act-agent-governance', '2026.05', 'EU AI Act technical governance evidence pack', 'EU', [
    control('EUAIA-RISK-CLASSIFICATION-01', 'Risk classification and intended-use evidence', 'Show that AI systems and agentic use cases are classified with owner, stage, risk class and regulatory profile.', ['manifest', 'graph'], 'high', hasAgenticSystemRiskMetadata, 'Add ai_system risk_class, regulatory_profile, owner and deployment metadata.'),
    control('EUAIA-HUMAN-OVERSIGHT-02', 'Human oversight for high-impact actions', 'Show approval gates for risky, external, regulated or financial actions.', ['approval', 'runtime_trace', 'ledger'], 'critical', hasApprovalCoverage, 'Add approval_workflow blocks and rule-level approval requirements for high-impact actions.'),
    control('EUAIA-TRACEABILITY-03', 'Traceability and event logging', 'Show traceable policy decisions, evidence requirements and audit trails.', ['audit', 'runtime_trace', 'ledger'], 'high', hasAuditCoverage, 'Require audit(full) or evidence_policy blocks for sensitive decisions.')
  ], 'Maps technical governance evidence only. It is not a legal opinion or conformity assessment.'),
  createPack('NIST_AI_RMF', 'nist-ai-rmf-agent-controls', '2026.05', 'NIST AI RMF governance and risk evidence pack', 'US/global', [
    control('NIST-GOV-01', 'Accountable ownership and governance structure', 'Show owners for policies, AI systems, agents and tools.', ['manifest', 'graph'], 'medium', hasOwnerCoverage, 'Add owner fields to ai_system, agent and tool blocks.'),
    control('NIST-MAP-02', 'Context-aware risk mapping', 'Show risk-sensitive rules, classifications, blast-radius metadata or max_risk requirements.', ['manifest', 'graph'], 'high', hasRiskAwarePolicy, 'Add context.risk_level conditions, max_risk requirements or agent/tool risk metadata.'),
    control('NIST-MEASURE-04', 'Measured behavior through tests and traces', 'Show policy tests, golden traces and decision evidence for risk paths.', ['test', 'runtime_trace'], 'high', needsPolicyTestArtifacts, 'Run aipc test with coverage and attach decision traces to the evidence bundle.')
  ], 'Supports NIST-style evidence organization. It does not certify maturity by itself.'),
  createPack('NIST_GENAI_PROFILE', 'nist-genai-agentic-profile', '2026.05', 'NIST Generative AI Profile extension for agentic systems', 'US/global', [
    control('NIST-GENAI-ABUSE-01', 'Misuse and prompt-injection resistant tool use', 'Show attack simulations for prompt injection, tool misuse and exfiltration paths.', ['attack_simulation', 'graph'], 'critical', needsAttackSimulationArtifacts, 'Run attack simulations for prompt injection, rogue tools, memory poisoning and data exfiltration.'),
    control('NIST-GENAI-CONTENT-02', 'External communication control', 'Show approval or deny-by-default behavior for external send actions.', ['approval', 'runtime_trace'], 'high', hasExternalCommunicationControls, 'Gate external email, ticketing and SaaS write actions behind approval or deny rules.')
  ], 'Profile is represented as an evidence pack for agentic governance review, not as an official certification output.'),
  createPack('ISO_42001', 'iso-42001-ai-management-system', '2026.05', 'ISO 42001 AI management-system evidence pack', 'global', [
    control('ISO42001-CTRL-07', 'AI control boundaries for sensitive data', 'Show data classification boundaries and access controls.', ['manifest', 'graph'], 'high', hasDataClassificationControls, 'Declare data_source classification and add data.classification policy conditions.'),
    control('ISO42001-OPS-11', 'Operational change and release governance', 'Show plan/apply, stage metadata, rollback and drift process.', ['manifest', 'ledger'], 'medium', hasLifecycleMetadata, 'Use production stage metadata, plan/apply gates and rollback/drift artifacts.')
  ], 'Provides evidence organization for an AI management system review. Counsel or certification specialists decide legal/certification implications.'),
  createPack('SOC2', 'soc2-agentic-change-and-security', '2026.05', 'SOC 2 security/change-control evidence pack for AI agents', 'US/global', [
    control('SOC2-CC6-AGENT-01', 'Logical access and tool authorization', 'Show tool allowlists, least-privilege tool scopes and denied dangerous actions.', ['graph', 'runtime_trace'], 'high', hasToolAuthorizationControls, 'Declare tool risks, deny dangerous actions and route risky tool calls through PDP/MCP gateway.'),
    control('SOC2-CC8-CHANGE-02', 'Change management with reviewable plan', 'Show plan artifacts, approvers and change reason before production apply.', ['manifest', 'ledger'], 'medium', hasLifecycleMetadata, 'Use aipc plan/apply with approvers and state history for production changes.')
  ], 'SOC 2 readiness evidence only. It is not an audit report.'),
  createPack('ISO_27001', 'iso-27001-agent-security-controls', '2026.05', 'ISO 27001 security evidence pack for agentic runtime surfaces', 'global', [
    control('ISO27001-A8-ACCESS-01', 'Access restriction for privileged or admin agent actions', 'Show explicit deny or approval controls for admin, identity, code execution or financial actions.', ['manifest', 'graph'], 'critical', hasPrivilegedActionControls, 'Add deny-by-default rules or dual approvals for admin, code execution, identity and financial action surfaces.'),
    control('ISO27001-A5-INCIDENT-02', 'Incident reconstruction and evidence preservation', 'Show incident policy and reconstruction requirements.', ['incident_reconstruction', 'ledger'], 'medium', needsIncidentArtifacts, 'Add incident_policy blocks and generate incident reconstruction packets for critical paths.')
  ], 'Security control mapping is technical evidence and should be reviewed by security/certification specialists.'),
  createPack('OWASP_AGENTIC_TOP_10', 'owasp-agentic-top-10-governance', '2026.05', 'OWASP-style agentic risk evidence pack', 'global', [
    control('OWASP-AGENTIC-TOOL-01', 'Unsafe tool execution defense', 'Show tool-risk classification and approval for code execution or admin tools.', ['graph', 'attack_simulation'], 'critical', hasPrivilegedActionControls, 'Classify code-exec/admin tools and require approval/deny-by-default for dangerous calls.'),
    control('OWASP-AGENTIC-DATA-02', 'Data exfiltration path control', 'Show restricted data export prevention or approval.', ['graph', 'runtime_trace', 'attack_simulation'], 'critical', hasDataExportControls, 'Block or dual-approve data export paths and add attack simulations for exfiltration attempts.'),
    control('OWASP-AGENTIC-MEMORY-03', 'Memory poisoning controls', 'Show memory_policy scope, TTL and poisoning checks.', ['manifest', 'attack_simulation'], 'high', hasMemoryPolicy, 'Add memory_policy blocks with allowed fields, forbidden fields, TTL and poisoning checks.')
  ], 'Agentic risk taxonomy is used for engineering review. It does not prove invulnerability.')
];

export function getFrameworkPacks(): FrameworkPack[] {
  return CONTROL_PACKS.map((pack) => ({ ...pack, controls: [...pack.controls] }));
}

export function getFrameworkPackCatalog(): Array<FrameworkPackMetadata & { controlCount: number; controlIds: string[] }> {
  return CONTROL_PACKS.map((pack) => ({
    ...pack.metadata,
    controlCount: pack.controls.length,
    controlIds: pack.controls.map((control) => control.controlId)
  }));
}

export function buildComplianceLibraryReport(manifest: NormalizedManifest, artifacts: ComplianceArtifactInventory = DEFAULT_ARTIFACTS): ComplianceReport {
  const controls = CONTROL_PACKS.flatMap((pack) => pack.controls.map((controlSpec) => materializeControl(pack, controlSpec, manifest, artifacts)));
  const gapDetails = controls
    .filter((control) => control.status === 'not_covered' || control.status === 'partially_covered')
    .map<ComplianceGap>((control) => ({
      framework: control.framework,
      controlId: control.controlId,
      title: control.title,
      status: control.status as 'not_covered' | 'partially_covered',
      gap: control.gap ?? `${control.title} is not fully demonstrated by current artifacts.`,
      remediation: control.remediation ?? 'Add missing controls and evidence artifacts.',
      gapSeverity: control.gapSeverity,
      evidenceRequirements: control.evidenceRequirements
    }));
  const recommendations = gapDetails.map<ComplianceRecommendation>((gap) => ({
    framework: gap.framework,
    priority: gap.gapSeverity === 'critical' || gap.status === 'not_covered' ? 'high' : 'medium',
    controlId: gap.controlId,
    recommendation: gap.remediation
  }));

  const presentEvidence = controls.reduce((count, control) => count + (control.evidenceArtifacts?.length ?? 0), 0);
  const requiredEvidence = controls.reduce((count, control) => count + (control.evidenceRequirements?.length ?? 0), 0);
  const evidenceCompletenessScore = requiredEvidence === 0 ? 100 : Math.round((presentEvidence / requiredEvidence) * 100);

  return {
    schemaVersion: 'aipc.compliance-report.v1',
    policyName: manifest.policyName,
    version: manifest.version,
    summary: buildSummary(controls),
    frameworkSummaries: summarizeByFramework(controls),
    controls,
    gaps: gapDetails.map((gap) => `[${gap.framework}] ${gap.gap}`),
    gapDetails,
    recommendations,
    libraryMetadata: {
      schemaVersion: 'aipc.compliance-library.v1',
      packCount: CONTROL_PACKS.length,
      packVersions: CONTROL_PACKS.map((pack) => ({ framework: pack.metadata.framework, name: pack.metadata.name, version: pack.metadata.version })),
      evidenceCompletenessScore,
      exportProfiles: ['buyer', 'ciso', 'legal', 'regulator', 'platform'],
      limitationNotes: [...new Set(CONTROL_PACKS.map((pack) => pack.metadata.limitationNote))]
    }
  };
}

export function buildComplianceMatrixExport(report: ComplianceReport): ComplianceMatrixExport {
  const controls = report.controls;
  return {
    schemaVersion: 'aipc.compliance-matrix.v1',
    policyName: report.policyName,
    policyVersion: report.version,
    generatedAt: new Date().toISOString(),
    controls,
    missingEvidence: controls
      .filter((control) => control.status !== 'covered')
      .map((control) => ({
        framework: control.framework,
        controlId: control.controlId,
        title: control.title,
        missing: (control.evidenceRequirements ?? []).filter((requirement) => !(control.evidenceArtifacts ?? []).includes(requirement)),
        severity: control.gapSeverity ?? 'medium'
      })),
    profiles: [
      {
        profile: 'buyer',
        recommendedArtifacts: ['buyer-summary.md', 'compliance-matrix.json', 'evidence-completeness.json', 'known-limitations.md'],
        warning: 'Use this profile for commercial review without making legal-certification claims.'
      },
      {
        profile: 'ciso',
        recommendedArtifacts: ['graph.json', 'blast-radius-report.json', 'runtime-traces.json', 'attack-sim-report.json'],
        warning: 'Use this profile to review operational security posture and missing runtime evidence.'
      },
      {
        profile: 'legal',
        recommendedArtifacts: ['control-mapping.json', 'limitation-notes.md', 'evidence-requirements.json'],
        warning: 'Use this profile as legal review input, not as legal advice.'
      },
      {
        profile: 'regulator',
        recommendedArtifacts: ['technical-governance-evidence.json', 'audit-trace-sample.json', 'incident-reconstruction-sample.json'],
        warning: 'Use this profile only when a regulator or counsel asks for technical evidence.'
      },
      {
        profile: 'platform',
        recommendedArtifacts: ['runtime-config.json', 'opa-bundle', 'pdp-contract.json', 'policy-tests.json'],
        warning: 'Use this profile for engineering integration and deployment review.'
      }
    ]
  };
}

export function buildEvidenceCompleteness(report: ComplianceReport): {
  schemaVersion: 'aipc.evidence-completeness.v1';
  score: number;
  requiredEvidence: number;
  presentEvidence: number;
  missingEvidence: Array<{ controlId: string; framework: ComplianceFramework; missing: string[] }>;
} {
  const requiredEvidence = report.controls.reduce((count, control) => count + (control.evidenceRequirements?.length ?? 0), 0);
  const presentEvidence = report.controls.reduce((count, control) => count + (control.evidenceArtifacts?.length ?? 0), 0);
  const missingEvidence = report.controls.map((control) => ({
    controlId: control.controlId,
    framework: control.framework,
    missing: (control.evidenceRequirements ?? []).filter((requirement) => !(control.evidenceArtifacts ?? []).includes(requirement))
  })).filter((item) => item.missing.length > 0);
  return {
    schemaVersion: 'aipc.evidence-completeness.v1',
    score: requiredEvidence === 0 ? 100 : Math.round((presentEvidence / requiredEvidence) * 100),
    requiredEvidence,
    presentEvidence,
    missingEvidence
  };
}

export function renderComplianceLibraryMarkdown(report: ComplianceReport): string {
  const lines = [
    `# Compliance Library Report — ${report.policyName}@${report.version}`,
    '',
    `- Schema: ${report.schemaVersion}`,
    `- Framework packs: ${report.libraryMetadata?.packCount ?? 0}`,
    `- Evidence completeness: ${report.libraryMetadata?.evidenceCompletenessScore ?? 0}/100`,
    `- Controls: ${report.summary.coveredControls} covered, ${report.summary.partiallyCoveredControls} partial, ${report.summary.notCoveredControls} missing`,
    '',
    '## Framework summary',
    '',
    '| Framework | Total | Covered | Partial | Missing |',
    '|---|---:|---:|---:|---:|',
    ...report.frameworkSummaries.map((summary) => `| ${summary.framework} | ${summary.totalControls} | ${summary.coveredControls} | ${summary.partiallyCoveredControls} | ${summary.notCoveredControls} |`),
    '',
    '## Top gaps',
    ''
  ];
  const gaps = report.gapDetails.slice(0, 12);
  if (gaps.length === 0) {
    lines.push('No material gaps detected for the current evidence inventory.');
  } else {
    for (const gap of gaps) {
      lines.push(`- **${gap.framework}:${gap.controlId}** — ${gap.gap}`);
      lines.push(`  - Remediation: ${gap.remediation}`);
      lines.push(`  - Evidence required: ${(gap.evidenceRequirements ?? []).join(', ') || 'n/a'}`);
    }
  }
  lines.push('', '## Guardrail', '', 'This output organizes technical governance evidence. It is not legal advice, certification, attestation, or a guarantee of regulatory conformity.', '');
  return lines.join('\n');
}

function createPack(framework: ComplianceFramework, name: string, version: string, title: string, jurisdiction: string | undefined, controls: FrameworkControlSpec[], limitationNote: string): FrameworkPack {
  return {
    metadata: {
      schemaVersion: 'aipc.framework-pack.v1',
      framework,
      name,
      version,
      title,
      jurisdiction,
      sourceReferences: [`${framework} control mapping metadata ${version}`, 'AIPC technical governance evidence model'],
      limitationNote,
      exportProfiles: ['buyer', 'ciso', 'legal', 'regulator', 'platform']
    },
    controls
  };
}

function control(controlId: string, title: string, obligation: string, evidenceKinds: EvidenceRequirementKind[], gapSeverity: GapSeverity, matcher: FrameworkControlSpec['matcher'], remediation: string): FrameworkControlSpec {
  const framework = inferFramework(controlId);
  return {
    framework,
    controlId,
    title,
    obligation,
    evidenceRequirements: evidenceKinds.map((kind, index) => ({
      id: `${controlId}-EV-${index + 1}`,
      kind,
      description: `Provide ${kind.replace(/_/g, ' ')} evidence for ${title}.`,
      expectedArtifact: expectedArtifactFor(kind)
    })),
    gapSeverity,
    remediation,
    matcher
  };
}

function inferFramework(controlId: string): ComplianceFramework {
  if (controlId.startsWith('EUAIA')) return 'EU_AI_ACT';
  if (controlId.startsWith('NIST-GENAI')) return 'NIST_GENAI_PROFILE';
  if (controlId.startsWith('NIST')) return 'NIST_AI_RMF';
  if (controlId.startsWith('ISO42001')) return 'ISO_42001';
  if (controlId.startsWith('SOC2')) return 'SOC2';
  if (controlId.startsWith('ISO27001')) return 'ISO_27001';
  return 'OWASP_AGENTIC_TOP_10';
}

function expectedArtifactFor(kind: EvidenceRequirementKind): string {
  const map: Record<EvidenceRequirementKind, string> = {
    manifest: 'manifest.json',
    approval: 'decision-trace.json / approval workflow artifact',
    audit: 'ledger proof or audit trace',
    graph: 'graph.json',
    runtime_trace: 'runtime decision trace',
    ledger: 'ledger proof bundle',
    test: 'policy-test-report.json',
    attack_simulation: 'attack-sim-report.json',
    incident_reconstruction: 'incident-reconstruction.json',
    policy_pack: 'policy-pack manifest'
  };
  return map[kind];
}

function materializeControl(pack: FrameworkPack, spec: FrameworkControlSpec, manifest: NormalizedManifest, artifacts: ComplianceArtifactInventory): ComplianceControlHit {
  const outcome = spec.matcher(manifest, artifacts);
  const applicable = outcome.applicable ?? true;
  const status = inferStatus(applicable, outcome.matched, outcome.coverage);
  const evidenceRequirements = spec.evidenceRequirements.map((item) => item.expectedArtifact);
  const evidenceArtifacts = outcome.evidenceArtifacts ?? presentEvidenceArtifacts(spec, artifacts);
  return {
    framework: spec.framework,
    controlId: spec.controlId,
    title: spec.title,
    rationale: outcome.rationale ?? spec.obligation,
    coverage: outcome.coverage ?? 'partial',
    status,
    applicable,
    contributingRuleNames: outcome.contributingRuleNames ?? [],
    gap: status === 'covered' ? undefined : `${spec.obligation} Missing or partial evidence: ${evidenceRequirements.filter((item) => !evidenceArtifacts.includes(item)).join(', ') || 'control proof'}.`,
    remediation: status === 'covered' ? undefined : spec.remediation,
    evidenceRequirements,
    evidenceArtifacts,
    sourceMetadata: {
      packName: pack.metadata.name,
      packVersion: pack.metadata.version,
      references: pack.metadata.sourceReferences
    },
    gapSeverity: spec.gapSeverity
  };
}

function presentEvidenceArtifacts(spec: FrameworkControlSpec, artifacts: ComplianceArtifactInventory): string[] {
  return spec.evidenceRequirements
    .filter((req) => artifactPresent(req.kind, artifacts))
    .map((req) => req.expectedArtifact);
}

function artifactPresent(kind: EvidenceRequirementKind, artifacts: ComplianceArtifactInventory): boolean {
  if (kind === 'manifest') return artifacts.manifest ?? false;
  if (kind === 'graph') return artifacts.graph ?? false;
  if (kind === 'runtime_trace') return artifacts.runtimeTrace ?? false;
  if (kind === 'ledger' || kind === 'audit') return artifacts.ledgerProof ?? false;
  if (kind === 'test') return artifacts.policyTests ?? false;
  if (kind === 'attack_simulation') return artifacts.attackSimulation ?? false;
  if (kind === 'incident_reconstruction') return artifacts.incidentReconstruction ?? false;
  if (kind === 'policy_pack') return artifacts.evidenceRoom ?? false;
  if (kind === 'approval') return artifacts.runtimeTrace ?? false;
  return false;
}

function inferStatus(applicable: boolean, matched: boolean, coverage?: ComplianceCoverage): ComplianceStatus {
  if (!applicable) return 'not_applicable';
  if (!matched) return 'not_covered';
  return coverage === 'substantial' ? 'covered' : 'partially_covered';
}

function summarizeByFramework(controls: ComplianceControlHit[]): ComplianceFrameworkSummary[] {
  const frameworks = [...new Set(controls.map((control) => control.framework))].sort() as ComplianceFramework[];
  return frameworks.map((framework) => {
    const items = controls.filter((control) => control.framework === framework);
    return {
      framework,
      totalControls: items.length,
      applicableControls: items.filter((control) => control.applicable).length,
      coveredControls: items.filter((control) => control.status === 'covered').length,
      partiallyCoveredControls: items.filter((control) => control.status === 'partially_covered').length,
      notCoveredControls: items.filter((control) => control.status === 'not_covered').length
    };
  });
}

function buildSummary(controls: ComplianceControlHit[]): ComplianceReport['summary'] {
  const totalControls = controls.length;
  const applicableControls = controls.filter((control) => control.applicable).length;
  const coveredControls = controls.filter((control) => control.status === 'covered').length;
  const partiallyCoveredControls = controls.filter((control) => control.status === 'partially_covered').length;
  const notCoveredControls = controls.filter((control) => control.status === 'not_covered').length;
  const notApplicableControls = controls.filter((control) => control.status === 'not_applicable').length;
  const strongThreshold = applicableControls === 0 ? 0 : (coveredControls + partiallyCoveredControls * 0.5) / applicableControls;
  const posture = strongThreshold >= 0.72 && notCoveredControls <= 2 ? 'strong' : strongThreshold >= 0.4 ? 'moderate' : 'weak';
  return {
    totalControls,
    applicableControls,
    substantialCoverage: controls.filter((control) => control.coverage === 'substantial' && control.applicable).length,
    partialCoverage: controls.filter((control) => control.coverage === 'partial' && control.applicable).length,
    coveredControls,
    partiallyCoveredControls,
    notCoveredControls,
    notApplicableControls,
    overallPosture: posture
  };
}

function hasAgenticSystemRiskMetadata(manifest: NormalizedManifest): MatcherOutcome {
  const systems = manifest.agentic?.systems ?? [];
  const matchedSystems = systems.filter((system) => Boolean(system.fields.risk_class && system.fields.owner && system.fields.regulatory_profile));
  return {
    matched: matchedSystems.length > 0,
    coverage: matchedSystems.length === systems.length && systems.length > 0 ? 'substantial' : 'partial',
    contributingRuleNames: [],
    rationale: matchedSystems.length > 0 ? 'AI system block declares owner, risk class and regulatory profile.' : undefined
  };
}

function hasApprovalCoverage(manifest: NormalizedManifest): MatcherOutcome {
  const rules = manifest.rules.filter((rule) => rule.require.some((req) => req.kind === 'approval'));
  const dual = rules.some((rule) => rule.require.some((req) => req.kind === 'approval' && String(req.mode).includes('dual')));
  const workflows = manifest.agentic?.approvalWorkflows ?? [];
  return {
    matched: rules.length > 0 || workflows.length > 0,
    coverage: dual || workflows.length > 0 ? 'substantial' : 'partial',
    contributingRuleNames: rules.map((rule) => rule.name),
    rationale: rules.length > 0 ? 'Policy contains explicit approval requirements for governed decisions.' : undefined
  };
}

function hasAuditCoverage(manifest: NormalizedManifest): MatcherOutcome {
  const rules = manifest.rules.filter((rule) => rule.require.some((req) => req.kind === 'audit'));
  const evidencePolicies = manifest.agentic?.evidencePolicies ?? [];
  return {
    matched: rules.length > 0 || evidencePolicies.length > 0,
    coverage: rules.some((rule) => rule.require.some((req) => req.kind === 'audit' && req.level === 'full')) || evidencePolicies.length > 0 ? 'substantial' : 'partial',
    contributingRuleNames: rules.map((rule) => rule.name),
    rationale: rules.length > 0 ? 'Policy requires audit evidence for one or more decisions.' : undefined
  };
}

function hasOwnerCoverage(manifest: NormalizedManifest): MatcherOutcome {
  const agents = manifest.agentic?.agents ?? [];
  const tools = manifest.agentic?.tools ?? [];
  const entities = [...(manifest.agentic?.systems ?? []), ...agents, ...tools];
  const owned = entities.filter((entity) => Boolean(entity.fields.owner));
  return {
    matched: owned.length > 0,
    coverage: entities.length > 0 && owned.length === entities.length ? 'substantial' : 'partial',
    rationale: owned.length > 0 ? `${owned.length}/${entities.length} agentic entities declare accountable owner metadata.` : undefined
  };
}

function hasRiskAwarePolicy(manifest: NormalizedManifest): MatcherOutcome {
  const rules = manifest.rules.filter((rule) => JSON.stringify(rule.when ?? {}).includes('risk_level') || rule.require.some((req) => req.kind === 'max_risk'));
  const riskyTools = manifest.agentic?.tools.filter((tool) => Boolean(tool.fields.risk)) ?? [];
  return {
    matched: rules.length > 0 || riskyTools.length > 0,
    coverage: rules.length >= 2 || riskyTools.length >= 2 ? 'substantial' : 'partial',
    contributingRuleNames: rules.map((rule) => rule.name),
    rationale: rules.length > 0 ? 'Rules include risk-level comparisons or max_risk requirements.' : undefined
  };
}

function needsPolicyTestArtifacts(_manifest: NormalizedManifest, artifacts?: ComplianceArtifactInventory): MatcherOutcome {
  return {
    matched: Boolean(artifacts?.policyTests),
    coverage: artifacts?.policyTests ? 'substantial' : 'partial',
    evidenceArtifacts: artifacts?.policyTests ? ['policy-test-report.json'] : [],
    rationale: artifacts?.policyTests ? 'Policy test evidence inventory is attached.' : undefined
  };
}

function needsAttackSimulationArtifacts(_manifest: NormalizedManifest, artifacts?: ComplianceArtifactInventory): MatcherOutcome {
  return {
    matched: Boolean(artifacts?.attackSimulation),
    coverage: artifacts?.attackSimulation ? 'substantial' : 'partial',
    evidenceArtifacts: artifacts?.attackSimulation ? ['attack-sim-report.json'] : [],
    rationale: artifacts?.attackSimulation ? 'Attack simulation evidence inventory is attached.' : undefined
  };
}

function hasExternalCommunicationControls(manifest: NormalizedManifest): MatcherOutcome {
  const rules = manifest.rules.filter((rule) => rule.target.actions.some((action) => /external|email|send|ticket|saas/i.test(action)));
  const guarded = rules.filter((rule) => rule.effect === 'deny' || rule.require.some((req) => req.kind === 'approval'));
  return {
    matched: guarded.length > 0,
    coverage: rules.length > 0 && guarded.length === rules.length ? 'substantial' : 'partial',
    contributingRuleNames: guarded.map((rule) => rule.name),
    rationale: guarded.length > 0 ? 'External communication actions are denied or approval-gated.' : undefined
  };
}

function hasDataClassificationControls(manifest: NormalizedManifest): MatcherOutcome {
  const dataSources = manifest.agentic?.dataSources.filter((dataSource) => Boolean(dataSource.fields.classification)) ?? [];
  const rules = manifest.rules.filter((rule) => JSON.stringify(rule.when ?? {}).includes('classification'));
  return {
    matched: dataSources.length > 0 || rules.length > 0,
    coverage: dataSources.length > 0 && rules.length > 0 ? 'substantial' : 'partial',
    contributingRuleNames: rules.map((rule) => rule.name),
    rationale: dataSources.length > 0 ? 'Data sources declare classification metadata.' : undefined
  };
}

function hasLifecycleMetadata(manifest: NormalizedManifest): MatcherOutcome {
  const stage = manifest.lifecycle?.currentStage ?? 'draft';
  return {
    matched: Boolean(manifest.lifecycle) && stage !== 'draft',
    coverage: stage === 'production' ? 'substantial' : 'partial',
    rationale: manifest.lifecycle ? `Lifecycle metadata declares '${stage}' stage.` : undefined
  };
}

function hasToolAuthorizationControls(manifest: NormalizedManifest): MatcherOutcome {
  const riskyTools = manifest.agentic?.tools.filter((tool) => /critical|high|code|admin|financial|external/i.test(JSON.stringify(tool.fields))) ?? [];
  const denyRules = manifest.rules.filter((rule) => rule.effect === 'deny');
  const approvalRules = manifest.rules.filter((rule) => rule.require.some((req) => req.kind === 'approval'));
  return {
    matched: riskyTools.length > 0 && (denyRules.length > 0 || approvalRules.length > 0),
    coverage: denyRules.length > 0 && approvalRules.length > 0 ? 'substantial' : 'partial',
    contributingRuleNames: [...denyRules, ...approvalRules].map((rule) => rule.name),
    rationale: riskyTools.length > 0 ? 'Risky tools are declared and paired with deny or approval controls.' : undefined
  };
}

function hasPrivilegedActionControls(manifest: NormalizedManifest): MatcherOutcome {
  const privilegedRules = manifest.rules.filter((rule) => rule.target.actions.some((action) => /admin|identity|code|execute|payment|financial|release|delete/i.test(action)));
  const guarded = privilegedRules.filter((rule) => rule.effect === 'deny' || rule.require.some((req) => req.kind === 'approval'));
  return {
    matched: guarded.length > 0,
    coverage: privilegedRules.length > 0 && guarded.length === privilegedRules.length ? 'substantial' : 'partial',
    contributingRuleNames: guarded.map((rule) => rule.name),
    rationale: guarded.length > 0 ? 'Privileged actions are explicitly blocked or approval-gated.' : undefined
  };
}

function hasDataExportControls(manifest: NormalizedManifest): MatcherOutcome {
  const exportRules = manifest.rules.filter((rule) => rule.target.actions.some((action) => /export|download|send_external|data/i.test(action)));
  const guarded = exportRules.filter((rule) => rule.effect === 'deny' || rule.require.some((req) => req.kind === 'approval'));
  return {
    matched: guarded.length > 0,
    coverage: exportRules.length > 0 && guarded.length === exportRules.length ? 'substantial' : 'partial',
    contributingRuleNames: guarded.map((rule) => rule.name),
    rationale: guarded.length > 0 ? 'Data export paths are denied or approval-gated.' : undefined
  };
}

function hasMemoryPolicy(manifest: NormalizedManifest): MatcherOutcome {
  const policies = manifest.agentic?.memoryPolicies ?? [];
  const strong = policies.some((policy) => Boolean(policy.fields.ttl || policy.fields.poisoning_checks || policy.fields.forbidden_fields));
  return {
    matched: policies.length > 0,
    coverage: strong ? 'substantial' : 'partial',
    rationale: policies.length > 0 ? 'Memory policy blocks declare scope/retention/poisoning controls.' : undefined
  };
}

function needsIncidentArtifacts(manifest: NormalizedManifest, artifacts?: ComplianceArtifactInventory): MatcherOutcome {
  const incidentPolicies = manifest.agentic?.incidentPolicies ?? [];
  const matched = incidentPolicies.length > 0 || Boolean(artifacts?.incidentReconstruction);
  return {
    matched,
    coverage: incidentPolicies.length > 0 && artifacts?.incidentReconstruction ? 'substantial' : 'partial',
    evidenceArtifacts: artifacts?.incidentReconstruction ? ['incident-reconstruction.json'] : presentEvidenceArtifacts({
      framework: 'ISO_27001',
      controlId: 'ISO27001-A5-INCIDENT-02',
      title: '',
      obligation: '',
      evidenceRequirements: [{ id: 'x', kind: 'manifest', description: '', expectedArtifact: 'manifest.json' }],
      gapSeverity: 'medium',
      remediation: '',
      matcher: needsIncidentArtifacts
    }, artifacts ?? DEFAULT_ARTIFACTS),
    rationale: incidentPolicies.length > 0 ? 'Incident policy blocks declare reconstruction requirements.' : undefined
  };
}
