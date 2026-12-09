import { CompileReport } from '../../shared/src';
import { ComplianceDelta, diffComplianceReports } from '../../compliance-mapper/src';
import { DecisionTrace } from '../../runtime-js/src';
import { ManifestDiffSummary } from '../../semantic-diff/src';
import { ComplianceReport, ManifestLifecycle, ManifestPrecedenceModel, ManifestApprovalModel, NormalizedManifest, PromotionStage } from '../../aipl-ast/src';
import { PromotionMetadata } from '../../registry/src';

export interface DiligenceInput {
  manifest: NormalizedManifest;
  complianceReport: ComplianceReport;
  compileReport: CompileReport;
  decisionTrace: DecisionTrace;
  promotion?: PromotionMetadata;
  diff?: ManifestDiffSummary;
  comparedTo?: { policyName: string; version: string };
  generatedAt?: string;
}

export interface DiligenceReport {
  schemaVersion: string;
  generatedAt: string;
  policy: {
    policyName: string;
    version: string;
    currentStage: PromotionStage;
    defaultEffect: 'allow' | 'deny';
    ruleCount: number;
    comparedTo?: { policyName: string; version: string };
  };
  executiveSummary: {
    headline: string;
    narrative: string;
    strengths: string[];
    watchouts: string[];
  };
  buyerReadiness: {
    overall: 'strong' | 'moderate' | 'weak';
    governance: 'strong' | 'moderate' | 'weak';
    compliance: 'strong' | 'moderate' | 'weak';
    operational: 'strong' | 'moderate' | 'weak';
    diligenceConfidence: 'high' | 'medium' | 'low';
  };
  controlPlane: {
    approvalModel: ManifestApprovalModel | undefined;
    lifecycle: ManifestLifecycle | undefined;
    precedenceModel: ManifestPrecedenceModel | undefined;
  };
  compliance: {
    summary: ComplianceReport['summary'];
    frameworkSummaries: ComplianceReport['frameworkSummaries'];
    topGaps: ComplianceReport['gapDetails'];
    recommendations: ComplianceReport['recommendations'];
  };
  decisionEvidence: {
    finalEffect: DecisionTrace['finalEffect'];
    decisionMode: DecisionTrace['decisionMode'];
    explanation: string;
    winningRules: string[];
    approvalStatus: DecisionTrace['approvalSummary']['status'];
    lifecycleAllowed: boolean;
  };
  changeAnalysis?: {
    totalChanges: number;
    highSeverityChanges: number;
    complianceDelta: ComplianceDelta;
    summary: string;
  };
  diligenceChecklist: Array<{
    area: string;
    status: 'ready' | 'partial' | 'missing';
    evidence: string;
  }>;
  residualRisks: string[];
  nextActions: string[];
}

export function buildDiligenceReport(input: DiligenceInput): DiligenceReport {
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const stage = input.promotion?.stage ?? input.manifest.lifecycle?.currentStage ?? 'draft';
  const governance = scoreGovernance(input.manifest);
  const compliance = input.complianceReport.summary.overallPosture;
  const operational = scoreOperational(input.decisionTrace, input.compileReport);
  const overall = maxWeakness([governance, compliance, operational]);
  const diligenceConfidence = deriveConfidence(input.compileReport, input.complianceReport, input.decisionTrace);
  const strengths = buildStrengths(input.manifest, input.complianceReport, input.decisionTrace);
  const watchouts = buildWatchouts(input.complianceReport, input.compileReport, input.diff);
  const changeAnalysis = input.diff ? {
    totalChanges: input.diff.totalChanges,
    highSeverityChanges: input.diff.highSeverityChanges,
    complianceDelta: input.diff.complianceDelta,
    summary: summarizeChangeAnalysis(input.diff)
  } : undefined;

  return {
    schemaVersion: 'aipc.diligence.v0.1',
    generatedAt,
    policy: {
      policyName: input.manifest.policyName,
      version: input.manifest.version,
      currentStage: stage,
      defaultEffect: input.manifest.defaultEffect,
      ruleCount: input.manifest.rules.length,
      comparedTo: input.comparedTo
    },
    executiveSummary: {
      headline: buildHeadline(input.manifest, input.complianceReport, governance, diligenceConfidence),
      narrative: buildNarrative(input.manifest, input.complianceReport, input.decisionTrace, changeAnalysis),
      strengths,
      watchouts
    },
    buyerReadiness: {
      overall,
      governance,
      compliance,
      operational,
      diligenceConfidence
    },
    controlPlane: {
      approvalModel: input.manifest.approvalModel,
      lifecycle: input.manifest.lifecycle,
      precedenceModel: input.manifest.precedenceModel
    },
    compliance: {
      summary: input.complianceReport.summary,
      frameworkSummaries: input.complianceReport.frameworkSummaries,
      topGaps: input.complianceReport.gapDetails.slice(0, 5),
      recommendations: input.complianceReport.recommendations.slice(0, 5)
    },
    decisionEvidence: {
      finalEffect: input.decisionTrace.finalEffect,
      decisionMode: input.decisionTrace.decisionMode,
      explanation: input.decisionTrace.explanation,
      winningRules: input.decisionTrace.winningRules,
      approvalStatus: input.decisionTrace.approvalSummary.status,
      lifecycleAllowed: input.decisionTrace.lifecycleSummary.allowed
    },
    changeAnalysis,
    diligenceChecklist: buildChecklist(input.manifest, input.complianceReport, input.decisionTrace, input.compileReport),
    residualRisks: buildResidualRisks(input.complianceReport, input.manifest, input.diff),
    nextActions: buildNextActions(input.complianceReport, input.manifest, input.diff)
  };
}

export function renderDiligenceMarkdown(report: DiligenceReport): string {
  const compared = report.policy.comparedTo ? `\nCompared to: ${report.policy.comparedTo.policyName}@${report.policy.comparedTo.version}` : '';
  const frameworkLines = report.compliance.frameworkSummaries
    .map((item) => `- ${item.framework}: ${item.coveredControls} covered / ${item.partiallyCoveredControls} partial / ${item.notCoveredControls} not covered`)
    .join('\n');
  const checklistLines = report.diligenceChecklist
    .map((item) => `- [${item.status.toUpperCase()}] ${item.area}: ${item.evidence}`)
    .join('\n');
  const strengthLines = report.executiveSummary.strengths.map((item) => `- ${item}`).join('\n');
  const watchoutLines = report.executiveSummary.watchouts.map((item) => `- ${item}`).join('\n');
  const nextActionLines = report.nextActions.map((item) => `- ${item}`).join('\n');
  const residualLines = report.residualRisks.map((item) => `- ${item}`).join('\n');
  const changeSection = report.changeAnalysis ? `
## Change Analysis
- Total changes: ${report.changeAnalysis.totalChanges}
- High severity changes: ${report.changeAnalysis.highSeverityChanges}
- Compliance gained: ${report.changeAnalysis.complianceDelta.gainedControls.length}
- Compliance lost: ${report.changeAnalysis.complianceDelta.lostControls.length}
- Summary: ${report.changeAnalysis.summary}
` : '';

  return `# AIPC Diligence Summary

## Policy
- Name: ${report.policy.policyName}
- Version: ${report.policy.version}
- Stage: ${report.policy.currentStage}
- Default effect: ${report.policy.defaultEffect}
- Rules: ${report.policy.ruleCount}${compared}

## Executive Summary
**${report.executiveSummary.headline}**

${report.executiveSummary.narrative}

## Buyer Readiness
- Overall: ${report.buyerReadiness.overall}
- Governance: ${report.buyerReadiness.governance}
- Compliance: ${report.buyerReadiness.compliance}
- Operational: ${report.buyerReadiness.operational}
- Diligence confidence: ${report.buyerReadiness.diligenceConfidence}

## Strengths
${strengthLines || '- None'}

## Watchouts
${watchoutLines || '- None'}

## Compliance Posture
- Overall posture: ${report.compliance.summary.overallPosture}
- Covered controls: ${report.compliance.summary.coveredControls}
- Partially covered controls: ${report.compliance.summary.partiallyCoveredControls}
- Not covered controls: ${report.compliance.summary.notCoveredControls}

${frameworkLines || '- No framework summaries'}

## Diligence Checklist
${checklistLines || '- None'}

## Residual Risks
${residualLines || '- None'}

## Next Actions
${nextActionLines || '- None'}
${changeSection}
`;
}

function buildHeadline(manifest: NormalizedManifest, complianceReport: ComplianceReport, governance: 'strong' | 'moderate' | 'weak', confidence: 'high' | 'medium' | 'low'): string {
  return `${manifest.policyName}@${manifest.version} presents ${complianceReport.summary.overallPosture} compliance posture with ${governance} governance and ${confidence} diligence confidence.`;
}

function buildNarrative(manifest: NormalizedManifest, complianceReport: ComplianceReport, trace: DecisionTrace, changeAnalysis?: DiligenceReport['changeAnalysis']): string {
  const changeFragment = changeAnalysis ? ` Compared with the prior version, the package shows ${changeAnalysis.totalChanges} tracked semantic changes and ${changeAnalysis.highSeverityChanges} high-severity changes.` : '';
  return `The policy package ships with lifecycle, precedence, approval and traceable decision evidence. The sampled decision resolved to '${trace.finalEffect}' via '${trace.decisionMode}', while the compliance layer reports '${complianceReport.summary.overallPosture}' overall posture across ${complianceReport.summary.totalControls} control checks.${changeFragment} This is the kind of output a buyer can review quickly without reverse-engineering the compiler internals.`;
}

function scoreGovernance(manifest: NormalizedManifest): 'strong' | 'moderate' | 'weak' {
  const hasApproval = (manifest.approvalModel?.rulesRequiringApproval.length ?? 0) > 0;
  const hasLifecycle = Boolean(manifest.lifecycle && manifest.lifecycle.allowedDecisionStages.length > 0);
  const hasPrecedence = Boolean(manifest.precedenceModel?.strategy);
  if (hasApproval && hasLifecycle && hasPrecedence) return 'strong';
  if (hasApproval || hasLifecycle || hasPrecedence) return 'moderate';
  return 'weak';
}

function scoreOperational(trace: DecisionTrace, compileReport: CompileReport): 'strong' | 'moderate' | 'weak' {
  const diagnosticErrors = compileReport.diagnostics.filter((item) => item.severity === 'error').length;
  if (diagnosticErrors > 0) return 'weak';
  if (trace.lifecycleSummary.allowed && trace.winningRules.length > 0) return 'strong';
  return 'moderate';
}

function deriveConfidence(compileReport: CompileReport, complianceReport: ComplianceReport, trace: DecisionTrace): 'high' | 'medium' | 'low' {
  const hasErrors = compileReport.diagnostics.some((item) => item.severity === 'error');
  if (hasErrors) return 'low';
  if (complianceReport.summary.overallPosture === 'strong' && trace.lifecycleSummary.allowed) return 'high';
  return 'medium';
}

function maxWeakness(values: Array<'strong' | 'moderate' | 'weak'>): 'strong' | 'moderate' | 'weak' {
  if (values.includes('weak')) return 'weak';
  if (values.includes('moderate')) return 'moderate';
  return 'strong';
}

function buildStrengths(manifest: NormalizedManifest, complianceReport: ComplianceReport, trace: DecisionTrace): string[] {
  const items: string[] = [];
  if (manifest.approvalModel?.rulesRequiringApproval.length) items.push('Approval requirements are modeled explicitly in the manifest.');
  if (manifest.lifecycle?.currentStage) items.push(`Lifecycle stage '${manifest.lifecycle.currentStage}' is encoded in the package.`);
  if (manifest.precedenceModel?.strategy) items.push(`Precedence strategy '${manifest.precedenceModel.strategy}' is declared and traceable.`);
  if (trace.winningRules.length > 0) items.push('Decision traces identify winning rules and explain final effect.');
  if (complianceReport.summary.coveredControls > 0) items.push('The package already demonstrates non-trivial control coverage across supported frameworks.');
  return items;
}

function buildWatchouts(complianceReport: ComplianceReport, compileReport: CompileReport, diff?: ManifestDiffSummary): string[] {
  const items: string[] = [];
  if (complianceReport.summary.notCoveredControls > 0) items.push(`${complianceReport.summary.notCoveredControls} controls remain not covered and will surface in diligence.`);
  if (compileReport.diagnostics.some((item) => item.severity === 'warning')) items.push('Compiler warnings still exist and should be reviewed before broad buyer circulation.');
  if (diff && diff.highSeverityChanges > 0) items.push(`${diff.highSeverityChanges} high-severity semantic changes need explicit change rationale.`);
  return items;
}

function buildChecklist(manifest: NormalizedManifest, complianceReport: ComplianceReport, trace: DecisionTrace, compileReport: CompileReport) {
  return [
    {
      area: 'Compiler integrity',
      status: compileReport.diagnostics.some((item) => item.severity === 'error') ? 'missing' : 'ready',
      evidence: compileReport.summary
    },
    {
      area: 'Decision explainability',
      status: trace.winningRules.length > 0 ? 'ready' : 'partial',
      evidence: trace.explanation
    },
    {
      area: 'Approval governance',
      status: (manifest.approvalModel?.rulesRequiringApproval.length ?? 0) > 0 ? 'ready' : 'partial',
      evidence: `${manifest.approvalModel?.rulesRequiringApproval.length ?? 0} rules require approval.`
    },
    {
      area: 'Lifecycle discipline',
      status: manifest.lifecycle ? 'ready' : 'missing',
      evidence: manifest.lifecycle ? `Current stage '${manifest.lifecycle.currentStage}' with ${manifest.lifecycle.allowedDecisionStages.join(', ')} allowed decision stages.` : 'No lifecycle metadata present.'
    },
    {
      area: 'Compliance mapping',
      status: complianceReport.summary.coveredControls > 0 ? 'ready' : 'partial',
      evidence: `${complianceReport.summary.coveredControls} covered controls, ${complianceReport.summary.partiallyCoveredControls} partially covered.`
    }
  ] as Array<{ area: string; status: 'ready' | 'partial' | 'missing'; evidence: string }>;
}

function buildResidualRisks(complianceReport: ComplianceReport, manifest: NormalizedManifest, diff?: ManifestDiffSummary): string[] {
  const items: string[] = [];
  if (complianceReport.summary.notCoveredControls > 0) items.push('Residual regulatory coverage gaps remain and should be disclosed with remediation posture.');
  if ((manifest.lifecycle?.currentStage ?? 'draft') !== 'production') items.push('The currently compiled package is not yet staged as production-ready.');
  if (diff?.complianceDelta.lostControls.length) items.push(`Compared version loses ${diff.complianceDelta.lostControls.length} covered controls.`);
  return items;
}

function buildNextActions(complianceReport: ComplianceReport, manifest: NormalizedManifest, diff?: ManifestDiffSummary): string[] {
  const items: string[] = [];
  const topRecs = complianceReport.recommendations.slice(0, 3).map((item) => item.recommendation);
  items.push(...topRecs);
  if ((manifest.lifecycle?.currentStage ?? 'draft') !== 'production') items.push('Promote the package through staging/production to strengthen operational diligence posture.');
  if (diff?.highSeverityChanges) items.push('Prepare explicit change justification for high-severity semantic deltas before buyer review.');
  return [...new Set(items)];
}

function summarizeChangeAnalysis(diff: ManifestDiffSummary): string {
  if (diff.highSeverityChanges > 0) {
    return `This version introduces ${diff.highSeverityChanges} high-severity semantic changes and should be reviewed as a material governance update.`;
  }
  return `This version introduces ${diff.totalChanges} semantic changes with no high-severity deltas.`;
}
