import { NormalizedManifest } from '../../aipl-ast/src';
import { PermissionGraph, PermissionGraphNode, PermissionGraphRiskPath } from '../../graph-engine/src';

export type BlastRadiusLevel = 'low' | 'medium' | 'high' | 'critical';
export type BlastRadiusDimensionKey =
  | 'financial_exposure'
  | 'data_exposure'
  | 'external_action_exposure'
  | 'regulatory_exposure'
  | 'tool_chain_escalation'
  | 'human_oversight_gap';

export interface BlastRadiusScenario {
  schemaVersion?: string;
  name?: string;
  description?: string;
  agent?: string;
  tool?: string;
  action?: string;
  resource?: string;
  dataClassification?: string;
  recordsAffected?: number;
  financialExposureUsd?: number;
  externalAction?: boolean;
  regulatoryFrameworks?: string[];
  toolChainDepth?: number;
  humanApprovalPresent?: boolean;
  evidencePresent?: boolean;
  notes?: string[];
}

export interface BlastRadiusDimension {
  key: BlastRadiusDimensionKey;
  label: string;
  score: number;
  level: BlastRadiusLevel;
  explanation: string;
  factors: string[];
  requiredControls: string[];
}

export interface BlastRadiusWorstCasePath {
  title: string;
  nodes: string[];
  severity: BlastRadiusLevel;
  explanation: string;
}

export interface BlastRadiusReport {
  schemaVersion: 'aipc.blast-radius.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  scenario: Required<Pick<BlastRadiusScenario, 'name' | 'description'>> & BlastRadiusScenario;
  score: number;
  level: BlastRadiusLevel;
  dimensions: BlastRadiusDimension[];
  worstCasePath: BlastRadiusWorstCasePath;
  contributingFactors: string[];
  requiredControls: string[];
  residualRisk: {
    level: BlastRadiusLevel;
    explanation: string;
    acceptedOnlyIf: string[];
  };
  explainability: {
    formula: string;
    notes: string[];
  };
}

export interface BlastRadiusDelta {
  schemaVersion: 'aipc.blast-radius-delta.v1';
  from?: {
    score: number;
    level: BlastRadiusLevel;
  };
  to: {
    score: number;
    level: BlastRadiusLevel;
  };
  delta: {
    score: number;
    levelChanged: boolean;
    direction: 'reduced' | 'unchanged' | 'increased';
  };
  interpretation: string;
}

export function buildBlastRadiusReport(input: {
  manifest: NormalizedManifest;
  graph: PermissionGraph;
  scenario?: BlastRadiusScenario;
}): BlastRadiusReport {
  const scenario = normalizeScenario(input.scenario, input.manifest, input.graph);
  const dimensions = [
    scoreFinancialExposure(input.graph, scenario),
    scoreDataExposure(input.graph, scenario),
    scoreExternalActionExposure(input.graph, scenario),
    scoreRegulatoryExposure(input.manifest, input.graph, scenario),
    scoreToolChainEscalation(input.graph, scenario),
    scoreHumanOversightGap(input.graph, scenario)
  ];
  const score = Math.round(dimensions.reduce((sum, dimension) => sum + dimension.score, 0) / dimensions.length);
  const level = scoreToLevel(score);
  const topFactors = dimensions
    .flatMap((dimension) => dimension.factors.map((factor) => `${dimension.label}: ${factor}`))
    .slice(0, 12);
  const controls = [...new Set(dimensions.flatMap((dimension) => dimension.requiredControls))];
  const worstCasePath = buildWorstCasePath(input.graph, dimensions, level);

  return {
    schemaVersion: 'aipc.blast-radius.v1',
    generatedAt: new Date().toISOString(),
    policyName: input.manifest.policyName,
    policyVersion: input.manifest.version,
    scenario,
    score,
    level,
    dimensions,
    worstCasePath,
    contributingFactors: topFactors,
    requiredControls: controls,
    residualRisk: {
      level: residualRiskLevel(level, controls.length, scenario),
      explanation: buildResidualRiskExplanation(level, scenario, controls.length),
      acceptedOnlyIf: [
        'A named accountable owner accepts the residual risk for the specific deployment stage.',
        'Approval and evidence gates are testable through policy tests or runtime decision traces.',
        'The final Evidence Room packet states the remaining assumptions and limitations clearly.'
      ]
    },
    explainability: {
      formula: 'Average of six deterministic dimensions: financial, data, external action, regulatory, tool-chain escalation, and human oversight gap. Each dimension is scored 0-100 from graph metadata plus optional scenario fields.',
      notes: [
        'This is an explainable governance simulator, not actuarial loss modelling.',
        'Scores are intentionally conservative for external actions, restricted data, code execution, financial actions, and missing approvals.',
        'Use scenario files to make buyer demos concrete without claiming a universal risk number.'
      ]
    }
  };
}

export function diffBlastRadiusReports(from: BlastRadiusReport | undefined, to: BlastRadiusReport): BlastRadiusDelta {
  const scoreDelta = to.score - (from?.score ?? 0);
  const direction: BlastRadiusDelta['delta']['direction'] = scoreDelta < 0 ? 'reduced' : scoreDelta > 0 ? 'increased' : 'unchanged';
  return {
    schemaVersion: 'aipc.blast-radius-delta.v1',
    from: from ? { score: from.score, level: from.level } : undefined,
    to: { score: to.score, level: to.level },
    delta: {
      score: scoreDelta,
      levelChanged: from ? from.level !== to.level : to.score > 0,
      direction
    },
    interpretation: direction === 'increased'
      ? 'Blast-radius exposure increased. Review approval, evidence, data and tool-chain controls before apply.'
      : direction === 'reduced'
        ? 'Blast-radius exposure reduced. Confirm the controls are enforceable at runtime and visible in evidence exports.'
        : 'No blast-radius score movement detected for the compared artifacts.'
  };
}

export function renderBlastRadiusMarkdown(report: BlastRadiusReport): string {
  const lines = [
    `# AIPC Blast Radius Report`,
    ``,
    `**Policy:** ${report.policyName}@${report.policyVersion}`,
    `**Scenario:** ${report.scenario.name}`,
    `**Score:** ${report.score}/100`,
    `**Level:** ${report.level}`,
    ``,
    `## Scenario`,
    report.scenario.description,
    ``,
    `## Dimensions`,
    `| Dimension | Score | Level | Explanation |`,
    `|---|---:|---|---|`,
    ...report.dimensions.map((dimension) => `| ${dimension.label} | ${dimension.score} | ${dimension.level} | ${escapeMarkdown(dimension.explanation)} |`),
    ``,
    `## Worst-case path`,
    `**${report.worstCasePath.title}** (${report.worstCasePath.severity})`,
    ``,
    report.worstCasePath.explanation,
    ``,
    `Path: ${report.worstCasePath.nodes.join(' -> ') || 'not available'}`,
    ``,
    `## Required controls`,
    ...report.requiredControls.map((control) => `- ${control}`),
    report.requiredControls.length === 0 ? '- No additional required controls detected for this scenario.' : '',
    ``,
    `## Residual risk`,
    `**${report.residualRisk.level}:** ${report.residualRisk.explanation}`,
    ``,
    `## Explainability`,
    report.explainability.formula
  ].filter((line) => line !== '');
  return `${lines.join('\n')}\n`;
}

function normalizeScenario(scenario: BlastRadiusScenario | undefined, manifest: NormalizedManifest, graph: PermissionGraph): Required<Pick<BlastRadiusScenario, 'name' | 'description'>> & BlastRadiusScenario {
  const mostRelevantAgent = graph.nodes.find((node) => node.kind === 'agent');
  const riskiestTool = [...graph.nodes]
    .filter((node) => node.kind === 'tool')
    .sort((left, right) => riskRank(nodeRiskLevel(right)) - riskRank(nodeRiskLevel(left)))[0];
  const highestData = [...graph.nodes]
    .filter((node) => node.kind === 'data_source')
    .sort((left, right) => classificationRank(String(right.metadata.classification ?? 'internal')) - classificationRank(String(left.metadata.classification ?? 'internal')))[0];
  return {
    name: scenario?.name ?? `${manifest.policyName} default operational scenario`,
    description: scenario?.description ?? 'Default deterministic scenario inferred from the permission graph and policy metadata.',
    agent: scenario?.agent ?? mostRelevantAgent?.entityName,
    tool: scenario?.tool ?? riskiestTool?.entityName,
    action: scenario?.action,
    resource: scenario?.resource,
    dataClassification: scenario?.dataClassification ?? String(highestData?.metadata.classification ?? 'internal'),
    recordsAffected: scenario?.recordsAffected ?? (highestData ? 1000 : 0),
    financialExposureUsd: scenario?.financialExposureUsd ?? inferFinancialExposure(graph),
    externalAction: scenario?.externalAction ?? graph.nodes.some((node) => /external|send|email|webhook/i.test(node.entityName)),
    regulatoryFrameworks: scenario?.regulatoryFrameworks ?? inferRegulatoryFrameworks(manifest),
    toolChainDepth: scenario?.toolChainDepth ?? Math.max(1, graph.edges.filter((edge) => edge.kind === 'uses_tool').length),
    humanApprovalPresent: scenario?.humanApprovalPresent ?? graph.edges.some((edge) => edge.kind === 'requires_approval'),
    evidencePresent: scenario?.evidencePresent ?? (graph.edges.some((edge) => edge.kind === 'requires_evidence') || graph.nodes.some((node) => node.kind === 'evidence_policy')),
    notes: scenario?.notes ?? []
  };
}

function scoreFinancialExposure(graph: PermissionGraph, scenario: BlastRadiusScenario): BlastRadiusDimension {
  const amount = scenario.financialExposureUsd ?? inferFinancialExposure(graph);
  let score = amount >= 1_000_000 ? 95 : amount >= 100_000 ? 80 : amount >= 10_000 ? 60 : amount > 0 ? 35 : 10;
  if (graph.nodes.some((node) => /payment|transfer|fund|finance|claim|invoice/i.test(node.entityName))) score += 10;
  return dimension('financial_exposure', 'Financial exposure', clamp(score), [
    amount > 0 ? `Scenario financial exposure is USD ${amount}.` : 'No direct financial amount supplied or inferred.',
    graph.nodes.some((node) => /payment|transfer|fund|finance|claim|invoice/i.test(node.entityName)) ? 'Graph contains financial/payment-like surfaces.' : 'No explicit financial surface was detected.'
  ], [
    'Require dual approval for fund movement, payment release, financial recommendations, and high-value external commitments.',
    'Include transaction amount, counterparty, policy hash, approver identity, and decision trace in evidence.'
  ]);
}

function scoreDataExposure(graph: PermissionGraph, scenario: BlastRadiusScenario): BlastRadiusDimension {
  const classification = scenario.dataClassification ?? highestClassification(graph);
  const records = scenario.recordsAffected ?? 0;
  let score = classification === 'restricted' ? 90 : classification === 'confidential' ? 75 : classification === 'internal' ? 45 : 15;
  if (records >= 100_000) score += 15;
  else if (records >= 10_000) score += 10;
  else if (records >= 1000) score += 5;
  return dimension('data_exposure', 'Data exposure', clamp(score), [
    `Highest data classification is ${classification}.`,
    records > 0 ? `Scenario touches approximately ${records} record(s).` : 'No record count supplied.'
  ], [
    'Apply redaction profiles by persona and bind sensitive data access to evidence retention.',
    'Block data export paths unless approval, purpose and retention controls are present.'
  ]);
}

function scoreExternalActionExposure(graph: PermissionGraph, scenario: BlastRadiusScenario): BlastRadiusDimension {
  const external = scenario.externalAction ?? false;
  const externalNodes = graph.nodes.filter((node) => /external|send|email|webhook|ticket|saas|browser/i.test(node.entityName));
  const dangerousActions = graph.nodes.filter((node) => node.kind === 'action' && /send|execute|release|delete|export|admin|payment|transfer|code/i.test(node.entityName));
  const score = clamp((external ? 55 : 15) + externalNodes.length * 6 + dangerousActions.length * 8);
  return dimension('external_action_exposure', 'External action exposure', score, [
    external ? 'Scenario includes an external action.' : 'Scenario does not explicitly include an external action.',
    `${externalNodes.length} external/SaaS-like graph node(s) and ${dangerousActions.length} high-impact action node(s) were detected.`
  ], [
    'Use deny-by-default for external sends, destructive actions, code execution, admin changes, and identity changes.',
    'Route external actions through approval workflows with expiry and evidence requirements.'
  ]);
}

function scoreRegulatoryExposure(manifest: NormalizedManifest, graph: PermissionGraph, scenario: BlastRadiusScenario): BlastRadiusDimension {
  const frameworks = scenario.regulatoryFrameworks ?? inferRegulatoryFrameworks(manifest);
  const complianceNodes = graph.nodes.filter((node) => node.kind === 'compliance_control');
  const uncovered = complianceNodes.filter((node) => node.metadata.status === 'not_covered').length;
  const partiallyCovered = complianceNodes.filter((node) => node.metadata.status === 'partially_covered').length;
  const score = clamp(frameworks.length * 12 + uncovered * 8 + partiallyCovered * 4);
  return dimension('regulatory_exposure', 'Regulatory exposure', score, [
    frameworks.length > 0 ? `Scenario references ${frameworks.join(', ')}.` : 'No explicit regulatory framework supplied.',
    `${uncovered} not-covered and ${partiallyCovered} partially-covered compliance control node(s) are visible in the graph.`
  ], [
    'Generate compliance matrix with evidence-present/evidence-missing status and limitation notes.',
    'Attach framework version metadata and avoid legal-conformance claims without counsel review.'
  ]);
}

function scoreToolChainEscalation(graph: PermissionGraph, scenario: BlastRadiusScenario): BlastRadiusDimension {
  const depth = scenario.toolChainDepth ?? 1;
  const criticalTools = graph.nodes.filter((node) => node.kind === 'tool' && ['critical', 'code_exec', 'financial', 'admin'].includes(String(node.metadata.risk))).length;
  const missingApprovalPaths = graph.riskPaths.filter((path) => path.kind === 'missing_approval_path').length;
  const score = clamp(depth * 12 + criticalTools * 18 + missingApprovalPaths * 15);
  return dimension('tool_chain_escalation', 'Tool-chain escalation', score, [
    `Scenario tool-chain depth is ${depth}.`,
    `${criticalTools} critical/code/financial/admin tool(s) and ${missingApprovalPaths} missing-approval path(s) were detected.`
  ], [
    'Classify tools by risk before discovery/use and block unknown high-impact tools by default.',
    'Require approval for code execution, data export, admin, identity, financial and external-send tools.'
  ]);
}

function scoreHumanOversightGap(graph: PermissionGraph, scenario: BlastRadiusScenario): BlastRadiusDimension {
  const approvalPresent = scenario.humanApprovalPresent ?? graph.edges.some((edge) => edge.kind === 'requires_approval');
  const evidencePresent = scenario.evidencePresent ?? graph.edges.some((edge) => edge.kind === 'requires_evidence');
  const ownerlessAgents = graph.nodes.filter((node) => node.kind === 'agent' && !node.metadata.owner).length;
  const score = clamp((approvalPresent ? 20 : 70) + (evidencePresent ? 0 : 20) + ownerlessAgents * 15);
  return dimension('human_oversight_gap', 'Human oversight gap', score, [
    approvalPresent ? 'At least one approval path exists.' : 'No approval path is visible.',
    evidencePresent ? 'At least one evidence path exists.' : 'No evidence path is visible.',
    `${ownerlessAgents} ownerless agent(s) detected.`
  ], [
    'Make human approval a first-class workflow with roles, timeout, expiry and required evidence.',
    'Require owners for every production agent and include ownership in incident reconstruction artifacts.'
  ]);
}

function dimension(key: BlastRadiusDimensionKey, label: string, score: number, factors: string[], requiredControls: string[]): BlastRadiusDimension {
  return {
    key,
    label,
    score,
    level: scoreToLevel(score),
    explanation: factors.join(' '),
    factors,
    requiredControls
  };
}

function buildWorstCasePath(graph: PermissionGraph, dimensions: BlastRadiusDimension[], fallbackLevel: BlastRadiusLevel): BlastRadiusWorstCasePath {
  const ranked = [...graph.riskPaths].sort((left, right) => riskRank(right.severity) - riskRank(left.severity));
  const topRiskPath: PermissionGraphRiskPath | undefined = ranked[0];
  if (topRiskPath) {
    return {
      title: topRiskPath.title,
      nodes: topRiskPath.path,
      severity: topRiskPath.severity,
      explanation: `${topRiskPath.explanation} Recommended control: ${topRiskPath.recommendedControl}`
    };
  }
  const topDimension = [...dimensions].sort((left, right) => right.score - left.score)[0];
  return {
    title: `${topDimension.label} dominates the scenario`,
    nodes: graph.nodes.filter((node) => node.riskLevel === 'high' || node.riskLevel === 'critical').map((node) => node.id).slice(0, 6),
    severity: fallbackLevel,
    explanation: topDimension.explanation
  };
}

function inferFinancialExposure(graph: PermissionGraph): number {
  if (graph.nodes.some((node) => /execute_transfer|release_funds|payment|fund|finance/i.test(node.entityName))) return 250_000;
  if (graph.nodes.some((node) => /claim|invoice|quote|contract/i.test(node.entityName))) return 50_000;
  return 0;
}

function highestClassification(graph: PermissionGraph): string {
  const classifications = graph.nodes
    .filter((node) => node.kind === 'data_source')
    .map((node) => String(node.metadata.classification ?? 'internal'))
    .sort((left, right) => classificationRank(right) - classificationRank(left));
  return classifications[0] ?? 'internal';
}

function inferRegulatoryFrameworks(manifest: NormalizedManifest): string[] {
  const fields = manifest.agentic?.regulatoryProfiles.flatMap((profile) => {
    const frameworks = profile.fields.frameworks;
    return Array.isArray(frameworks) ? frameworks.map((item) => String(item)) : [];
  }) ?? [];
  if (fields.length > 0) return [...new Set(fields)].sort();
  return ['EU_AI_ACT', 'NIST_AI_RMF', 'ISO_42001'];
}

function nodeRiskLevel(node: PermissionGraphNode): BlastRadiusLevel {
  return (node.riskLevel ?? 'low') as BlastRadiusLevel;
}

function scoreToLevel(score: number): BlastRadiusLevel {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

function residualRiskLevel(level: BlastRadiusLevel, controls: number, scenario: BlastRadiusScenario): BlastRadiusLevel {
  if (level === 'critical' && (scenario.humanApprovalPresent ?? false) && (scenario.evidencePresent ?? false) && controls >= 4) return 'high';
  if (level === 'high' && (scenario.humanApprovalPresent ?? false) && (scenario.evidencePresent ?? false)) return 'medium';
  return level;
}

function buildResidualRiskExplanation(level: BlastRadiusLevel, scenario: BlastRadiusScenario, controlCount: number): string {
  if (level === 'critical') return `Critical exposure remains unless the ${controlCount} recommended control(s) are enforced and tested for this scenario.`;
  if (level === 'high') return `High exposure is manageable only with runtime enforcement, approval evidence and explicit owner acceptance.`;
  if (level === 'medium') return `Medium exposure remains reviewable, but buyer demos should still show approval/evidence paths.`;
  return `Low exposure for this scenario, subject to the stated policy and graph assumptions.`;
}

function classificationRank(value: string): number {
  if (value === 'restricted') return 3;
  if (value === 'confidential') return 2;
  if (value === 'internal') return 1;
  return 0;
}

function riskRank(value: BlastRadiusLevel): number {
  return { low: 0, medium: 1, high: 2, critical: 3 }[value];
}

function clamp(value: number): number {
  if (Number.isNaN(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

function escapeMarkdown(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}
