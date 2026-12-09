import { createHash } from 'crypto';
import { mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import { ComplianceReport, NormalizedManifest, PromotionStage } from '../../aipl-ast/src';
import { CompileSuccess } from '../../compiler/src';
import { PermissionGraph, RuntimeConfigArtifact, UiMetadataArtifact } from '../../graph-engine/src';
import { BlastRadiusReport, buildBlastRadiusReport, diffBlastRadiusReports, BlastRadiusDelta } from '../../blast-radius/src';
import { diffComplianceReports } from '../../compliance-mapper/src';
import { diffManifests, ManifestDiffSummary, RuleChange } from '../../semantic-diff/src';

export type PlanSeverity = 'info' | 'warning' | 'high' | 'blocker';
export type PlanChangeClass =
  | 'add'
  | 'remove'
  | 'modify'
  | 'restrict'
  | 'expand'
  | 'approval-change'
  | 'evidence-change'
  | 'runtime-surface-change';

export interface PlanCurrentSnapshot {
  policyName: string;
  version: string;
  stage?: PromotionStage | string;
  manifest: NormalizedManifest;
  complianceReport: ComplianceReport;
  graph?: PermissionGraph;
  manifestHash?: string;
  artifactHash?: string;
  appliedAt?: string;
  planHash?: string;
}

export interface PlanCandidateArtifacts {
  manifest: NormalizedManifest;
  graph: PermissionGraph;
  runtimeConfig: RuntimeConfigArtifact;
  uiMetadata: UiMetadataArtifact;
  complianceReport: ComplianceReport;
  compileReport: unknown;
  riskMetadata: unknown;
  blastRadiusReport: BlastRadiusReport;
  schemaReport: unknown;
  domainModel: unknown;
  jsonSchemas: unknown;
  rego: string;
}

export interface PlanChange {
  id: string;
  class: PlanChangeClass;
  severity: PlanSeverity;
  entity: string;
  message: string;
  source?: string;
  requiresApproval: boolean;
}

export interface PlanRiskDelta {
  schemaVersion: 'aipc.plan-risk-delta.v1';
  from?: {
    riskPaths: number;
    criticalRiskPaths: number;
    highOrCriticalPaths: number;
    complianceGaps: number;
  };
  to: {
    riskPaths: number;
    criticalRiskPaths: number;
    highOrCriticalPaths: number;
    complianceGaps: number;
  };
  delta: {
    riskPaths: number;
    criticalRiskPaths: number;
    highOrCriticalPaths: number;
    complianceGaps: number;
  };
  interpretation: string;
}

export interface PlanGraphDelta {
  schemaVersion: 'aipc.plan-graph-delta.v1';
  from?: {
    nodes: number;
    edges: number;
    riskPaths: number;
    criticalRiskPaths: number;
  };
  to: {
    nodes: number;
    edges: number;
    riskPaths: number;
    criticalRiskPaths: number;
  };
  addedNodes: number;
  addedEdges: number;
  riskPathDelta: number;
  criticalRiskPathDelta: number;
}

export interface PlanArtifact {
  schemaVersion: 'aipc.plan.v1';
  planId: string;
  planHash: string;
  createdAt: string;
  policyName: string;
  fromVersion?: string;
  toVersion: string;
  stage: PromotionStage | string;
  sourceName?: string;
  stateDir?: string;
  status: 'no-op' | 'changes' | 'blocked';
  exitCode: 0 | 2 | 3;
  summary: {
    headline: string;
    totalChanges: number;
    blockerCount: number;
    highSeverityCount: number;
    approvalRequired: boolean;
    currentArtifactHash?: string;
    candidateArtifactHash: string;
    candidateManifestHash: string;
  };
  changes: PlanChange[];
  semanticDelta?: ManifestDiffSummary;
  complianceDelta: ReturnType<typeof diffComplianceReports>;
  riskDelta: PlanRiskDelta;
  graphDelta: PlanGraphDelta;
  blastRadiusDelta: BlastRadiusDelta;
  approvalsRequired: Array<{
    reason: string;
    roleHint: string;
    severity: PlanSeverity;
  }>;
  candidateArtifacts: PlanCandidateArtifacts;
  current?: PlanCurrentSnapshot;
  metadata: {
    command: string;
    noApplyWithoutPlan: true;
    notes: string[];
  };
}

export interface BuildPlanInput {
  candidate: CompileSuccess;
  current?: PlanCurrentSnapshot;
  stateDir?: string;
  command?: string;
}

export interface BuildTransitionPlanInput {
  policyName: string;
  from?: PlanCurrentSnapshot;
  to: PlanCurrentSnapshot;
  candidateArtifacts?: Partial<PlanCandidateArtifacts>;
  stateDir?: string;
  command?: string;
}

export function buildPlan(input: BuildPlanInput): PlanArtifact {
  return buildPlanFromArtifacts({
    policyName: input.candidate.manifest.policyName,
    from: input.current,
    to: {
      policyName: input.candidate.manifest.policyName,
      version: input.candidate.manifest.version,
      stage: input.candidate.manifest.lifecycle?.currentStage,
      manifest: input.candidate.manifest,
      complianceReport: input.candidate.complianceReport,
      graph: input.candidate.graph,
      manifestHash: sha256Json(input.candidate.manifest),
      artifactHash: sha256Json({ manifest: input.candidate.manifest, rego: input.candidate.rego, complianceReport: input.candidate.complianceReport })
    },
    candidateArtifacts: compileSuccessToCandidateArtifacts(input.candidate),
    stateDir: input.stateDir,
    command: input.command
  });
}

export function buildPlanFromArtifacts(input: BuildTransitionPlanInput): PlanArtifact {
  const now = new Date().toISOString();
  const fromManifest = input.from?.manifest;
  const toManifest = input.to.manifest;
  const complianceDelta = input.from
    ? diffComplianceReports(input.from.complianceReport, input.to.complianceReport)
    : diffComplianceReports(emptyComplianceReport(toManifest.policyName, '0.0.0'), input.to.complianceReport);
  const semanticDelta = fromManifest ? diffManifests(fromManifest, toManifest) : undefined;
  const graphDelta = buildGraphDelta(input.from?.graph, input.to.graph);
  const blastRadiusDelta = diffBlastRadiusReports(input.from ? buildBlastRadiusReport({ manifest: input.from.manifest, graph: input.from.graph ?? emptyGraph(input.from.manifest) }) : undefined, buildBlastRadiusReport({ manifest: input.to.manifest, graph: input.to.graph ?? emptyGraph(input.to.manifest) }));
  const riskDelta = buildRiskDelta(input.from?.graph, input.to.graph, input.from?.complianceReport, input.to.complianceReport);
  const changes = classifyChanges({ semanticDelta, complianceDelta, graphDelta, riskDelta, blastRadiusDelta, from: input.from, to: input.to });
  const blockerCount = changes.filter((change) => change.severity === 'blocker').length;
  const highSeverityCount = changes.filter((change) => change.severity === 'high' || change.severity === 'blocker').length;
  const totalChanges = changes.length;
  const status: PlanArtifact['status'] = blockerCount > 0 ? 'blocked' : totalChanges === 0 ? 'no-op' : 'changes';
  const exitCode: PlanArtifact['exitCode'] = status === 'blocked' ? 3 : status === 'changes' ? 2 : 0;
  const candidateArtifactHash = input.to.artifactHash ?? sha256Json({ manifest: input.to.manifest, complianceReport: input.to.complianceReport });
  const candidateManifestHash = input.to.manifestHash ?? sha256Json(input.to.manifest);

  const planWithoutHash: Omit<PlanArtifact, 'planHash'> = {
    schemaVersion: 'aipc.plan.v1',
    planId: buildPlanId(input.policyName, input.from?.version, input.to.version, now),
    createdAt: now,
    policyName: input.policyName,
    fromVersion: input.from?.version,
    toVersion: input.to.version,
    stage: input.to.stage ?? input.to.manifest.lifecycle?.currentStage ?? 'draft',
    sourceName: input.to.manifest.policyName,
    stateDir: input.stateDir,
    status,
    exitCode,
    summary: {
      headline: buildHeadline(status, input.policyName, input.from?.version, input.to.version, blockerCount, totalChanges),
      totalChanges,
      blockerCount,
      highSeverityCount,
      approvalRequired: changes.some((change) => change.requiresApproval) || (input.to.stage ?? input.to.manifest.lifecycle?.currentStage) === 'production',
      currentArtifactHash: input.from?.artifactHash,
      candidateArtifactHash,
      candidateManifestHash
    },
    changes,
    semanticDelta,
    complianceDelta,
    riskDelta,
    graphDelta,
    blastRadiusDelta,
    approvalsRequired: buildApprovalsRequired(changes, input.to.stage ?? input.to.manifest.lifecycle?.currentStage),
    candidateArtifacts: normalizeCandidateArtifacts(input),
    current: input.from,
    metadata: {
      command: input.command ?? 'aipc plan',
      noApplyWithoutPlan: true,
      notes: [
        'Plan is read-only and never mutates state.',
        'Production apply requires approver metadata and change reason.',
        'Blockers must be remediated or explicitly waived before buyer-grade promotion.'
      ]
    }
  };

  const planHash = `sha256:${sha256Json(planWithoutHash)}`;
  return { ...planWithoutHash, planHash };
}

export function verifyPlanHash(plan: PlanArtifact): { ok: boolean; expected: string; actual: string } {
  const { planHash, ...withoutHash } = plan;
  const expected = `sha256:${sha256Json(withoutHash)}`;
  return { ok: planHash === expected, expected, actual: planHash };
}

export function writePlanArtifacts(plan: PlanArtifact, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const files = [
    ['plan.json', plan],
    ['plan-risk-delta.json', plan.riskDelta],
    ['plan-compliance-delta.json', plan.complianceDelta],
    ['plan-graph-delta.json', plan.graphDelta],
    ['plan-blast-radius-delta.json', plan.blastRadiusDelta],
    ['candidate-manifest.json', plan.candidateArtifacts.manifest],
    ['candidate-runtime-config.json', plan.candidateArtifacts.runtimeConfig],
    ['candidate-graph.json', plan.candidateArtifacts.graph],
    ['candidate-blast-radius.json', plan.candidateArtifacts.blastRadiusReport]
  ] as const;
  const written: string[] = [];
  for (const [fileName, payload] of files) {
    writeFileSync(join(outDir, fileName), `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    written.push(join(outDir, fileName));
  }
  writeFileSync(join(outDir, 'plan-summary.md'), renderPlanSummaryMarkdown(plan), 'utf8');
  written.push(join(outDir, 'plan-summary.md'));
  return written;
}

export function renderPlanSummaryMarkdown(plan: PlanArtifact): string {
  const lines = [
    `# AIPC Plan Summary`,
    ``,
    `**Policy:** ${plan.policyName}`,
    `**Transition:** ${plan.fromVersion ?? 'new policy'} -> ${plan.toVersion}`,
    `**Stage:** ${plan.stage}`,
    `**Status:** ${plan.status}`,
    `**Plan hash:** ${plan.planHash}`,
    ``,
    `## Headline`,
    plan.summary.headline,
    ``,
    `## Change classes`,
    `| Class | Severity | Entity | Message |`,
    `|---|---:|---|---|`,
    ...plan.changes.map((change) => `| ${change.class} | ${change.severity} | ${escapeMarkdown(change.entity)} | ${escapeMarkdown(change.message)} |`),
    plan.changes.length === 0 ? `| no-op | info | policy | No semantic state change detected. |` : '',
    ``,
    `## Risk delta`,
    `- Risk paths: ${formatSigned(plan.riskDelta.delta.riskPaths)}`,
    `- Critical risk paths: ${formatSigned(plan.riskDelta.delta.criticalRiskPaths)}`,
    `- High/critical paths: ${formatSigned(plan.riskDelta.delta.highOrCriticalPaths)}`,
    `- Compliance gaps: ${formatSigned(plan.riskDelta.delta.complianceGaps)}`,
    ``,
    `## Blast radius delta`,
    `- Score: ${formatSigned(plan.blastRadiusDelta.delta.score)} (${plan.blastRadiusDelta.delta.direction})`,
    `- To level: ${plan.blastRadiusDelta.to.level}`,
    ``,
    `## Compliance delta`,
    `- Covered controls: ${plan.complianceDelta.fromCoveredControls} -> ${plan.complianceDelta.toCoveredControls}`,
    `- Not covered controls: ${plan.complianceDelta.fromNotCoveredControls} -> ${plan.complianceDelta.toNotCoveredControls}`,
    `- Gained controls: ${plan.complianceDelta.gainedControls.join(', ') || 'none'}`,
    `- Lost controls: ${plan.complianceDelta.lostControls.join(', ') || 'none'}`,
    ``,
    `## Approval gates`,
    ...plan.approvalsRequired.map((approval) => `- **${approval.severity}** ${approval.reason} (${approval.roleHint})`),
    plan.approvalsRequired.length === 0 ? `- No explicit approval gate required by this plan.` : '',
    ``,
    `## Apply rule`,
    `Do not apply this transition unless the plan hash above is the hash submitted to apply.`
  ].filter((line) => line !== '');
  return `${lines.join('\n')}\n`;
}

function compileSuccessToCandidateArtifacts(result: CompileSuccess): PlanCandidateArtifacts {
  return {
    manifest: result.manifest,
    graph: result.graph,
    runtimeConfig: result.runtimeConfig,
    uiMetadata: result.uiMetadata,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    riskMetadata: result.riskMetadata,
    blastRadiusReport: result.blastRadius,
    schemaReport: result.schemaReport,
    domainModel: result.domainModel,
    jsonSchemas: result.jsonSchemas,
    rego: result.rego
  };
}

function normalizeCandidateArtifacts(input: BuildTransitionPlanInput): PlanCandidateArtifacts {
  const provided = input.candidateArtifacts ?? {};
  return {
    manifest: provided.manifest ?? input.to.manifest,
    graph: provided.graph ?? input.to.graph ?? emptyGraph(input.to.manifest),
    runtimeConfig: provided.runtimeConfig ?? emptyRuntimeConfig(input.to.manifest),
    uiMetadata: provided.uiMetadata ?? {
      schemaVersion: 'aipc.ui-metadata.v1',
      policyName: input.to.manifest.policyName,
      policyVersion: input.to.manifest.version,
      commandCenter: { headline: 'State transition artifact generated from stored state.', cards: [], recommendedNextExport: 'plan-summary.md' },
      screens: [],
      entityIndex: []
    } as UiMetadataArtifact,
    complianceReport: provided.complianceReport ?? input.to.complianceReport,
    compileReport: provided.compileReport ?? { summary: 'transition plan generated from state artifacts' },
    riskMetadata: provided.riskMetadata ?? {},
    blastRadiusReport: provided.blastRadiusReport ?? buildBlastRadiusReport({ manifest: input.to.manifest, graph: input.to.graph ?? emptyGraph(input.to.manifest) }),
    schemaReport: provided.schemaReport ?? {},
    domainModel: provided.domainModel ?? {},
    jsonSchemas: provided.jsonSchemas ?? {},
    rego: provided.rego ?? ''
  };
}

function classifyChanges(input: {
  semanticDelta?: ManifestDiffSummary;
  complianceDelta: ReturnType<typeof diffComplianceReports>;
  graphDelta: PlanGraphDelta;
  riskDelta: PlanRiskDelta;
  blastRadiusDelta: BlastRadiusDelta;
  from?: PlanCurrentSnapshot;
  to: PlanCurrentSnapshot;
}): PlanChange[] {
  const changes: PlanChange[] = [];
  if (!input.from) {
    changes.push({
      id: 'change-001-new-policy',
      class: 'add',
      severity: input.to.stage === 'production' ? 'high' : 'warning',
      entity: input.to.policyName,
      message: `New policy ${input.to.policyName}@${input.to.version} will be introduced into state.`,
      requiresApproval: input.to.stage === 'production'
    });
  }

  for (const change of input.semanticDelta?.changes ?? []) {
    changes.push(ruleChangeToPlanChange(change, changes.length + 1));
  }

  if (input.complianceDelta.lostControls.length > 0) {
    changes.push({
      id: buildChangeId(changes.length + 1, 'lost-controls'),
      class: 'evidence-change',
      severity: 'blocker',
      entity: input.to.policyName,
      message: `Compliance coverage lost controls: ${input.complianceDelta.lostControls.join(', ')}.`,
      source: 'compliance-delta',
      requiresApproval: true
    });
  }

  if (input.graphDelta.addedEdges > 0 || input.graphDelta.addedNodes > 0) {
    changes.push({
      id: buildChangeId(changes.length + 1, 'graph-surface'),
      class: 'runtime-surface-change',
      severity: input.graphDelta.criticalRiskPathDelta > 0 ? 'blocker' : input.graphDelta.riskPathDelta > 0 ? 'high' : 'warning',
      entity: input.to.policyName,
      message: `Permission graph changes add ${input.graphDelta.addedNodes} node(s), ${input.graphDelta.addedEdges} edge(s), and ${formatSigned(input.graphDelta.riskPathDelta)} risk path(s).`,
      source: 'graph-delta',
      requiresApproval: input.graphDelta.riskPathDelta > 0
    });
  }

  if (input.riskDelta.delta.criticalRiskPaths > 0) {
    changes.push({
      id: buildChangeId(changes.length + 1, 'critical-risk'),
      class: 'expand',
      severity: 'blocker',
      entity: input.to.policyName,
      message: `Critical risk paths increased by ${input.riskDelta.delta.criticalRiskPaths}.`,
      source: 'risk-delta',
      requiresApproval: true
    });
  }

  if (input.blastRadiusDelta.delta.score > 0) {
    changes.push({
      id: buildChangeId(changes.length + 1, 'blast-radius-increase'),
      class: 'expand',
      severity: input.blastRadiusDelta.to.level === 'critical' ? 'blocker' : input.blastRadiusDelta.to.level === 'high' ? 'high' : 'warning',
      entity: input.to.policyName,
      message: `Blast-radius score increased by ${input.blastRadiusDelta.delta.score} point(s) to ${input.blastRadiusDelta.to.level}.`,
      source: 'blast-radius-delta',
      requiresApproval: input.blastRadiusDelta.to.level === 'high' || input.blastRadiusDelta.to.level === 'critical'
    });
  }

  return dedupeChanges(changes);
}

function ruleChangeToPlanChange(change: RuleChange, index: number): PlanChange {
  const klass: PlanChangeClass =
    change.kind === 'rule-added' ? 'add'
      : change.kind === 'rule-removed' ? 'remove'
        : change.kind === 'target-expanded' ? 'expand'
          : change.kind === 'target-narrowed' ? 'restrict'
            : change.kind === 'requirements-changed' ? 'approval-change'
              : change.kind === 'compliance-coverage-changed' ? 'evidence-change'
                : 'modify';
  const severity: PlanSeverity =
    change.kind === 'requirements-changed' && change.severity === 'high' ? 'blocker'
      : change.kind === 'rule-removed' && change.severity === 'high' ? 'blocker'
        : change.severity === 'high' ? 'high'
          : change.severity === 'warning' ? 'warning'
            : 'info';
  return {
    id: buildChangeId(index, change.kind),
    class: klass,
    severity,
    entity: change.ruleName,
    message: change.message,
    source: 'semantic-diff',
    requiresApproval: severity === 'high' || severity === 'blocker' || klass === 'approval-change'
  };
}

function dedupeChanges(changes: PlanChange[]): PlanChange[] {
  const seen = new Set<string>();
  return changes.filter((change) => {
    const key = `${change.class}:${change.severity}:${change.entity}:${change.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function buildApprovalsRequired(changes: PlanChange[], stage?: string): PlanArtifact['approvalsRequired'] {
  const approvals = changes
    .filter((change) => change.requiresApproval)
    .map((change) => ({
      reason: change.message,
      roleHint: change.severity === 'blocker' ? 'security_lead + policy_owner' : 'policy_owner',
      severity: change.severity
    }));
  if (stage === 'production') {
    approvals.push({
      reason: 'Production state transition requires explicit approver metadata and change reason.',
      roleHint: 'release_manager + accountable_owner',
      severity: 'high'
    });
  }
  return approvals;
}

function buildRiskDelta(fromGraph: PermissionGraph | undefined, toGraph: PermissionGraph | undefined, fromCompliance: ComplianceReport | undefined, toCompliance: ComplianceReport): PlanRiskDelta {
  const from = fromGraph ? riskSnapshot(fromGraph, fromCompliance) : undefined;
  const to = riskSnapshot(toGraph ?? emptyGraph({ policyName: toCompliance.policyName, version: toCompliance.version, schemaVersion: 'aipc.manifest.v0.5', defaultEffect: 'deny', rules: [] } as NormalizedManifest), toCompliance);
  return {
    schemaVersion: 'aipc.plan-risk-delta.v1',
    from,
    to,
    delta: {
      riskPaths: to.riskPaths - (from?.riskPaths ?? 0),
      criticalRiskPaths: to.criticalRiskPaths - (from?.criticalRiskPaths ?? 0),
      highOrCriticalPaths: to.highOrCriticalPaths - (from?.highOrCriticalPaths ?? 0),
      complianceGaps: to.complianceGaps - (from?.complianceGaps ?? 0)
    },
    interpretation: to.criticalRiskPaths > (from?.criticalRiskPaths ?? 0)
      ? 'Critical risk exposure increases. Treat as blocker until remediated or formally accepted.'
      : to.riskPaths > (from?.riskPaths ?? 0)
        ? 'Risk exposure expands. Review approval and evidence gates before apply.'
        : 'No increased graph-derived risk exposure detected.'
  };
}

function riskSnapshot(graph: PermissionGraph, compliance?: ComplianceReport): NonNullable<PlanRiskDelta['from']> {
  const highOrCriticalPaths = graph.riskPaths.filter((path) => path.severity === 'high' || path.severity === 'critical').length;
  return {
    riskPaths: graph.summary.riskPathCount,
    criticalRiskPaths: graph.summary.criticalRiskPathCount,
    highOrCriticalPaths,
    complianceGaps: compliance?.gapDetails.length ?? 0
  };
}

function buildGraphDelta(fromGraph: PermissionGraph | undefined, toGraph: PermissionGraph | undefined): PlanGraphDelta {
  const from = fromGraph ? {
    nodes: fromGraph.summary.nodeCount,
    edges: fromGraph.summary.edgeCount,
    riskPaths: fromGraph.summary.riskPathCount,
    criticalRiskPaths: fromGraph.summary.criticalRiskPathCount
  } : undefined;
  const to = toGraph ? {
    nodes: toGraph.summary.nodeCount,
    edges: toGraph.summary.edgeCount,
    riskPaths: toGraph.summary.riskPathCount,
    criticalRiskPaths: toGraph.summary.criticalRiskPathCount
  } : { nodes: 0, edges: 0, riskPaths: 0, criticalRiskPaths: 0 };
  return {
    schemaVersion: 'aipc.plan-graph-delta.v1',
    from,
    to,
    addedNodes: Math.max(0, to.nodes - (from?.nodes ?? 0)),
    addedEdges: Math.max(0, to.edges - (from?.edges ?? 0)),
    riskPathDelta: to.riskPaths - (from?.riskPaths ?? 0),
    criticalRiskPathDelta: to.criticalRiskPaths - (from?.criticalRiskPaths ?? 0)
  };
}

function emptyComplianceReport(policyName: string, version: string): ComplianceReport {
  return {
    schemaVersion: 'aipc.compliance-report.v0.2',
    policyName,
    version,
    summary: {
      totalControls: 0,
      applicableControls: 0,
      substantialCoverage: 0,
      partialCoverage: 0,
      coveredControls: 0,
      partiallyCoveredControls: 0,
      notCoveredControls: 0,
      notApplicableControls: 0,
      overallPosture: 'weak'
    },
    frameworkSummaries: [],
    controls: [],
    gaps: [],
    gapDetails: [],
    recommendations: []
  };
}

function emptyGraph(manifest: NormalizedManifest): PermissionGraph {
  return {
    schemaVersion: 'aipc.permission-graph.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    generatedFromManifestSchema: manifest.schemaVersion,
    nodes: [],
    edges: [],
    riskPaths: [],
    summary: {
      nodeCount: 0,
      edgeCount: 0,
      agentCount: 0,
      toolCount: 0,
      dataSourceCount: 0,
      actionCount: 0,
      approvalWorkflowCount: 0,
      evidencePolicyCount: 0,
      riskPathCount: 0,
      criticalRiskPathCount: 0
    }
  };
}

function emptyRuntimeConfig(manifest: NormalizedManifest): RuntimeConfigArtifact {
  return {
    schemaVersion: 'aipc.runtime-config.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    stage: manifest.lifecycle?.currentStage ?? 'draft',
    defaultEffect: manifest.defaultEffect,
    failMode: 'closed',
    decisionSurfaces: [],
    agents: [],
    toolRiskIndex: {},
    evidenceRequired: []
  } as RuntimeConfigArtifact;
}

function buildHeadline(status: PlanArtifact['status'], policyName: string, fromVersion: string | undefined, toVersion: string, blockers: number, changes: number): string {
  if (status === 'blocked') return `${policyName} ${fromVersion ?? 'new'} -> ${toVersion} has ${blockers} blocker(s); apply should not proceed.`;
  if (status === 'no-op') return `${policyName}@${toVersion} matches current state; no apply required.`;
  return `${policyName} ${fromVersion ?? 'new'} -> ${toVersion} has ${changes} change(s) and is ready for governed review.`;
}

function buildPlanId(policyName: string, fromVersion: string | undefined, toVersion: string, createdAt: string): string {
  return `plan_${sanitize(policyName)}_${sanitize(fromVersion ?? 'new')}_to_${sanitize(toVersion)}_${sha256(`${policyName}:${fromVersion ?? 'new'}:${toVersion}:${createdAt}`).slice(0, 12)}`;
}

function buildChangeId(index: number, suffix: string): string {
  return `change-${String(index).padStart(3, '0')}-${sanitize(suffix)}`;
}

function sanitize(value: string): string {
  return value.replace(/[^a-zA-Z0-9_-]+/g, '_').replace(/^_+|_+$/g, '') || 'item';
}

function sha256Json(input: unknown): string {
  return sha256(stableStringify(input));
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(',')}}`;
}

function formatSigned(value: number): string {
  if (value > 0) return `+${value}`;
  return String(value);
}

function escapeMarkdown(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}
