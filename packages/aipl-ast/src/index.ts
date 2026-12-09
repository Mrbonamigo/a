import { Diagnostic, SourceLocation } from '../../shared/src';

export type Effect = 'allow' | 'deny';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type DataClassification = 'public' | 'internal' | 'confidential' | 'restricted';
export type AuditLevel = 'none' | 'standard' | 'full';
export type ApprovalMode = 'human' | 'manager' | 'dual';
export type PromotionStage = 'draft' | 'staging' | 'production';
export type PrecedenceStrategy = 'most_specific_wins_deny_tiebreak';
export type ComplianceFramework =
  | 'EU_AI_ACT'
  | 'NIST_AI_RMF'
  | 'NIST_GENAI_PROFILE'
  | 'ISO_42001'
  | 'SOC2'
  | 'ISO_27001'
  | 'OWASP_AGENTIC_TOP_10';
export type ComplianceCoverage = 'partial' | 'substantial';
export type ComplianceStatus = 'covered' | 'partially_covered' | 'not_covered' | 'not_applicable';
export type CompliancePosture = 'strong' | 'moderate' | 'weak';
export type AiplSchemaVersion = 'aipl.v0' | 'aipl.v1';
export type AgenticBlockKind =
  | 'ai_system'
  | 'agent'
  | 'tool'
  | 'data_source'
  | 'action'
  | 'approval_workflow'
  | 'evidence_policy'
  | 'memory_policy'
  | 'incident_policy'
  | 'deployment'
  | 'regulatory_profile';
export type AiplPrimitive = string | number | boolean;
export type AiplValue = AiplPrimitive | AiplPrimitive[] | { [key: string]: AiplValue };

export interface AgenticBlock {
  kind: AgenticBlockKind;
  name: string;
  fields: Record<string, AiplValue>;
  sourceLocation?: SourceLocation;
}

export interface PolicyDocument {
  schemaVersion?: AiplSchemaVersion | string;
  policyName: string;
  version: string;
  defaultEffect: Effect;
  rules: PolicyRule[];
  agenticBlocks?: AgenticBlock[];
}

export interface PolicyRule {
  name: string;
  effect: Effect;
  target: RuleTarget;
  when?: ConditionExpression;
  require: Requirement[];
  reason?: string;
  tags: string[];
  sourceLocation?: SourceLocation;
}

export interface RuleTarget {
  actions: string[];
  resources: string[];
}

export type ConditionExpression =
  | { kind: 'all'; operands: ConditionExpression[] }
  | { kind: 'any'; operands: ConditionExpression[] }
  | { kind: 'not'; operand: ConditionExpression }
  | {
      kind: 'comparison';
      operator: 'eq' | 'neq' | 'in' | 'contains' | 'lt' | 'lte' | 'gt' | 'gte';
      left: ValueExpression;
      right: ValueExpression;
    };

export type ValueExpression =
  | { kind: 'reference'; path: string[] }
  | { kind: 'string'; value: string }
  | { kind: 'number'; value: number }
  | { kind: 'boolean'; value: boolean }
  | { kind: 'array'; items: ValueExpression[] };

export type Requirement =
  | { kind: 'approval'; mode: ApprovalMode | string }
  | { kind: 'audit'; level: string }
  | { kind: 'max_risk'; level: RiskLevel };

export interface ApprovalRequirementSpec {
  raw: string;
  kind: 'single' | 'multi' | 'dual';
  canonicalMode: string;
  roles: string[];
  label: string;
}

export interface ComplianceControlHit {
  framework: ComplianceFramework;
  controlId: string;
  title: string;
  rationale: string;
  coverage: ComplianceCoverage;
  status: ComplianceStatus;
  applicable: boolean;
  contributingRuleNames: string[];
  gap?: string;
  remediation?: string;
  evidenceRequirements?: string[];
  evidenceArtifacts?: string[];
  sourceMetadata?: {
    packName: string;
    packVersion: string;
    references: string[];
  };
  gapSeverity?: 'low' | 'medium' | 'high' | 'critical';
}

export interface ComplianceGap {
  framework: ComplianceFramework;
  controlId: string;
  title: string;
  status: Extract<ComplianceStatus, 'not_covered' | 'partially_covered'>;
  gap: string;
  remediation: string;
  gapSeverity?: 'low' | 'medium' | 'high' | 'critical';
  evidenceRequirements?: string[];
}

export interface ComplianceFrameworkSummary {
  framework: ComplianceFramework;
  totalControls: number;
  applicableControls: number;
  coveredControls: number;
  partiallyCoveredControls: number;
  notCoveredControls: number;
}

export interface ComplianceRecommendation {
  framework: ComplianceFramework;
  priority: 'high' | 'medium';
  controlId: string;
  recommendation: string;
}

export interface ComplianceReport {
  schemaVersion: string;
  policyName: string;
  version: string;
  summary: {
    totalControls: number;
    applicableControls: number;
    substantialCoverage: number;
    partialCoverage: number;
    coveredControls: number;
    partiallyCoveredControls: number;
    notCoveredControls: number;
    notApplicableControls: number;
    overallPosture: CompliancePosture;
  };
  frameworkSummaries: ComplianceFrameworkSummary[];
  controls: ComplianceControlHit[];
  gaps: string[];
  gapDetails: ComplianceGap[];
  recommendations: ComplianceRecommendation[];
  libraryMetadata?: {
    schemaVersion: string;
    packCount: number;
    packVersions: Array<{ framework: ComplianceFramework; name: string; version: string }>;
    evidenceCompletenessScore: number;
    exportProfiles: string[];
    limitationNotes: string[];
  };
}

export interface ManifestSemantics {
  orderedEnums: Array<{
    path: string;
    name: string;
    values: string[];
  }>;
}

export interface ApprovalRuleSummary {
  ruleId: string;
  ruleName: string;
  modes: string[];
  minimumAuditLevel?: string;
  workflows: ApprovalRequirementSpec[];
}

export interface ManifestApprovalModel {
  modes: string[];
  rulesRequiringApproval: ApprovalRuleSummary[];
}

export interface ManifestLifecycle {
  currentStage: PromotionStage;
  allowedDecisionStages: PromotionStage[];
  promotionRequiredForProduction: boolean;
}

export interface ManifestPrecedenceModel {
  strategy: PrecedenceStrategy;
  description: string;
}

export interface NormalizedAgenticModel {
  schemaVersion: string;
  declaredBlockCount: number;
  systems: AgenticBlock[];
  agents: AgenticBlock[];
  tools: AgenticBlock[];
  dataSources: AgenticBlock[];
  actions: AgenticBlock[];
  approvalWorkflows: AgenticBlock[];
  evidencePolicies: AgenticBlock[];
  memoryPolicies: AgenticBlock[];
  incidentPolicies: AgenticBlock[];
  deployments: AgenticBlock[];
  regulatoryProfiles: AgenticBlock[];
}

export interface NormalizedManifest {
  schemaVersion: string;
  sourceSchemaVersion?: string;
  policyName: string;
  version: string;
  defaultEffect: Effect;
  semantics?: ManifestSemantics;
  approvalModel?: ManifestApprovalModel;
  lifecycle?: ManifestLifecycle;
  precedenceModel?: ManifestPrecedenceModel;
  agentic?: NormalizedAgenticModel;
  rules: NormalizedRule[];
}

export interface NormalizedRule {
  id: string;
  name: string;
  effect: Effect;
  target: RuleTarget;
  when?: ConditionExpression;
  require: Requirement[];
  reason?: string;
  tags: string[];
}

export interface ValidationResult {
  diagnostics: Diagnostic[];
}

export function parseApprovalRequirementSpec(mode: string): ApprovalRequirementSpec {
  const trimmed = String(mode ?? '').trim();
  const [headRaw, tailRaw] = trimmed.split(':', 2);
  const head = headRaw.trim().toLowerCase();
  const roles = (tailRaw ?? '')
    .split(/[+,]/)
    .map((item) => item.trim())
    .filter(Boolean);

  if (head === 'dual') {
    return {
      raw: trimmed,
      kind: 'dual',
      canonicalMode: 'dual',
      roles: roles.length > 0 ? roles : ['requestor_peer', 'approver_peer'],
      label: roles.length > 0 ? `dual-control(${roles.join(', ')})` : 'dual-control'
    };
  }

  if (head === 'multi') {
    return {
      raw: trimmed,
      kind: 'multi',
      canonicalMode: 'multi',
      roles: roles.length > 0 ? roles : ['reviewer_one', 'reviewer_two'],
      label: roles.length > 0 ? `multi-step(${roles.join(' -> ')})` : 'multi-step'
    };
  }

  if (head === 'human') {
    return {
      raw: trimmed,
      kind: 'single',
      canonicalMode: 'human',
      roles: roles.length > 0 ? roles : ['human'],
      label: roles.length > 0 ? `human(${roles.join(', ')})` : 'human'
    };
  }

  if (head === 'manager') {
    return {
      raw: trimmed,
      kind: 'single',
      canonicalMode: 'manager',
      roles: roles.length > 0 ? roles : ['manager'],
      label: roles.length > 0 ? `manager(${roles.join(', ')})` : 'manager'
    };
  }

  return {
    raw: trimmed,
    kind: 'single',
    canonicalMode: head || 'human',
    roles: roles.length > 0 ? roles : [head || 'human'],
    label: roles.length > 0 ? `${head || 'human'}(${roles.join(', ')})` : (head || 'human')
  };
}
