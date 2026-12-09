import { ComplianceReport, NormalizedManifest } from '../../aipl-ast/src';
import { PermissionGraph, PermissionGraphRiskLevel } from '../../graph-engine/src';
import { Diagnostic } from '../../shared/src';
import { SchemaValidationReport } from '../../schema/src';

export interface CompilerPipelineStage {
  name: 'parse' | 'validate' | 'schema-contracts' | 'normalize' | 'graph' | 'risk' | 'compliance' | 'emit';
  ok: boolean;
  artifact?: string;
  diagnostics: number;
  note: string;
}

export interface RiskHint {
  code: string;
  severity: PermissionGraphRiskLevel;
  entity?: string;
  message: string;
  recommendedControl: string;
}

export interface MigrationHint {
  code: string;
  message: string;
  appliesTo: 'aipl.v0' | 'aipl.v1' | 'all';
}

export interface CompileReportV2Metadata {
  schemaVersion: 'aipc.compile-report-metadata.v1';
  pipeline: CompilerPipelineStage[];
  entityCoverage: {
    policyName: string;
    policyVersion: string;
    rules: number;
    agents: number;
    tools: number;
    dataSources: number;
    approvalWorkflows: number;
    evidencePolicies: number;
    graphNodes: number;
    graphEdges: number;
    complianceControls: number;
    complianceGaps: number;
  };
  riskHints: RiskHint[];
  migrationHints: MigrationHint[];
  artifactPlan: string[];
}

export function buildCompileReportV2Metadata(input: {
  manifest: NormalizedManifest;
  graph: PermissionGraph;
  complianceReport: ComplianceReport;
  schemaReport: SchemaValidationReport;
  diagnostics: Diagnostic[];
}): CompileReportV2Metadata {
  const { manifest, graph, complianceReport, schemaReport, diagnostics } = input;
  const errorCount = diagnostics.filter((item) => item.severity === 'error').length;
  const warningCount = diagnostics.filter((item) => item.severity === 'warning').length;
  const schemaDiagnostics = schemaReport.summary.errorCount + schemaReport.summary.blockerCount + schemaReport.summary.warningCount;
  const riskHints = graph.riskPaths.map<RiskHint>((riskPath) => ({
    code: riskPath.kind.toUpperCase(),
    severity: riskPath.severity,
    entity: riskPath.path[0],
    message: riskPath.explanation,
    recommendedControl: riskPath.recommendedControl
  }));

  return {
    schemaVersion: 'aipc.compile-report-metadata.v1',
    pipeline: [
      { name: 'parse', ok: errorCount === 0, diagnostics: diagnostics.filter((item) => item.code.startsWith('AIPL')).length, note: 'AIPL source parsed into policy document.' },
      { name: 'validate', ok: errorCount === 0, diagnostics: diagnostics.filter((item) => item.code.startsWith('AIPC')).length, note: 'Policy semantics and legacy compatibility checks completed.' },
      { name: 'schema-contracts', ok: schemaReport.summary.blockerCount === 0 && schemaReport.summary.errorCount === 0, artifact: 'schema-contracts-report.json', diagnostics: schemaDiagnostics, note: 'Agent-native contracts, required fields and references checked.' },
      { name: 'normalize', ok: true, artifact: 'manifest.json', diagnostics: 0, note: 'Normalized manifest generated for runtime and registry.' },
      { name: 'graph', ok: true, artifact: 'graph.json', diagnostics: graph.summary.riskPathCount, note: 'Permission graph generated with risk paths.' },
      { name: 'risk', ok: graph.summary.criticalRiskPathCount === 0, artifact: 'risk-metadata.json', diagnostics: graph.summary.riskPathCount, note: 'Risk metadata derived from graph and policy surfaces.' },
      { name: 'compliance', ok: complianceReport.summary.notCoveredControls === 0, artifact: 'compliance-report.json', diagnostics: complianceReport.gapDetails.length, note: 'Framework mapping and evidence gaps evaluated.' },
      { name: 'emit', ok: true, artifact: 'runtime-config.json, policy.rego, ui-metadata.json', diagnostics: warningCount, note: 'Runtime, OPA/Rego and UI artifacts emitted.' }
    ],
    entityCoverage: {
      policyName: manifest.policyName,
      policyVersion: manifest.version,
      rules: manifest.rules.length,
      agents: manifest.agentic?.agents.length ?? 0,
      tools: manifest.agentic?.tools.length ?? 0,
      dataSources: manifest.agentic?.dataSources.length ?? 0,
      approvalWorkflows: manifest.agentic?.approvalWorkflows.length ?? 0,
      evidencePolicies: manifest.agentic?.evidencePolicies.length ?? 0,
      graphNodes: graph.summary.nodeCount,
      graphEdges: graph.summary.edgeCount,
      complianceControls: complianceReport.summary.totalControls,
      complianceGaps: complianceReport.gapDetails.length
    },
    riskHints,
    migrationHints: buildMigrationHints(manifest),
    artifactPlan: ['manifest.json', 'graph.json', 'runtime-config.json', 'policy.rego', 'compliance-report.json', 'ui-metadata.json', 'schema-contracts-report.json', 'compile-report.json']
  };
}

export function buildRiskMetadataArtifact(graph: PermissionGraph, complianceReport: ComplianceReport): {
  schemaVersion: 'aipc.risk-metadata.v1';
  policyName: string;
  policyVersion: string;
  graphRiskSummary: PermissionGraph['summary'];
  riskPaths: PermissionGraph['riskPaths'];
  complianceGapSummary: {
    totalControls: number;
    notCoveredControls: number;
    partiallyCoveredControls: number;
    recommendations: number;
  };
  buyerInterpretation: string;
} {
  return {
    schemaVersion: 'aipc.risk-metadata.v1',
    policyName: graph.policyName,
    policyVersion: graph.policyVersion,
    graphRiskSummary: graph.summary,
    riskPaths: graph.riskPaths,
    complianceGapSummary: {
      totalControls: complianceReport.summary.totalControls,
      notCoveredControls: complianceReport.summary.notCoveredControls,
      partiallyCoveredControls: complianceReport.summary.partiallyCoveredControls,
      recommendations: complianceReport.recommendations.length
    },
    buyerInterpretation: graph.summary.criticalRiskPathCount > 0
      ? 'Critical paths remain visible and should be closed or explicitly accepted before a production buyer demo.'
      : 'No critical graph path is currently detected; review high/medium paths before claiming production readiness.'
  };
}

function buildMigrationHints(manifest: NormalizedManifest): MigrationHint[] {
  const hints: MigrationHint[] = [];
  if (manifest.sourceSchemaVersion !== 'aipl.v1') {
    hints.push({
      code: 'MIGRATE_TO_AIPL_V1',
      appliesTo: 'aipl.v0',
      message: 'Use aipc migrate --from v0 --to v1, then add agent/tool/data/evidence blocks so UI and graph artifacts become richer.'
    });
  }
  if ((manifest.agentic?.declaredBlockCount ?? 0) > 0 && (manifest.agentic?.evidencePolicies.length ?? 0) === 0) {
    hints.push({
      code: 'ADD_EVIDENCE_POLICY',
      appliesTo: 'aipl.v1',
      message: 'Add at least one evidence_policy block to strengthen Evidence Room and ledger exports.'
    });
  }
  if ((manifest.agentic?.agents.length ?? 0) > 0 && (manifest.agentic?.approvalWorkflows.length ?? 0) === 0) {
    hints.push({
      code: 'ADD_APPROVAL_WORKFLOW',
      appliesTo: 'aipl.v1',
      message: 'Add approval_workflow blocks so high-impact agent/tool paths have explicit human gates.'
    });
  }
  return hints;
}
