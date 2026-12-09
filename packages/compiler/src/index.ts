import { parsePolicySource } from '../../aipl-parser/src';
import {
  ApprovalMode,
  ComplianceReport,
  ConditionExpression,
  AgenticBlock,
  NormalizedAgenticModel,
  NormalizedManifest,
  parseApprovalRequirementSpec,
  PolicyDocument,
  PolicyRule,
  PromotionStage,
  Requirement,
  RiskLevel,
  ValidationResult,
  ValueExpression
} from '../../aipl-ast/src';
import { buildComplianceReport } from '../../compliance-mapper/src';
import { buildPermissionGraph, buildRuntimeConfig, buildUiMetadata, PermissionGraph, RuntimeConfigArtifact, UiMetadataArtifact } from '../../graph-engine/src';
import { buildCompileReportV2Metadata, buildRiskMetadataArtifact, CompileReportV2Metadata } from '../../compiler-diagnostics/src';
import { buildAgenticDomainModel, buildJsonSchemaCatalog, schemaDiagnosticsToCompilerDiagnostics, validateSchemaContracts, AgenticDomainModel, JsonSchemaDocument, SchemaValidationReport } from '../../schema/src';
import { buildBlastRadiusReport, BlastRadiusReport } from '../../blast-radius/src';
import { CompileReport, DiagnosticBag, summarizeDiagnostics } from '../../shared/src';
import { emitRego } from '../../rego-emitter/src';
import { defaultSemanticsCatalog, validateSemanticUsage } from '../../policy-semantics/src';

export interface CompileOptions {
  sourceName?: string;
  stage?: PromotionStage;
}

export interface CompileSuccess {
  ok: true;
  policy: PolicyDocument;
  manifest: NormalizedManifest;
  rego: string;
  complianceReport: ComplianceReport;
  graph: PermissionGraph;
  runtimeConfig: RuntimeConfigArtifact;
  uiMetadata: UiMetadataArtifact;
  domainModel: AgenticDomainModel;
  schemaReport: SchemaValidationReport;
  jsonSchemas: Record<string, JsonSchemaDocument>;
  riskMetadata: ReturnType<typeof buildRiskMetadataArtifact>;
  blastRadius: BlastRadiusReport;
  report: CompileReport & { metadata?: CompileReportV2Metadata };
}

export interface CompileFailure {
  ok: false;
  report: CompileReport;
}

export type CompileResult = CompileSuccess | CompileFailure;

const riskRank: Record<RiskLevel, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3
};

const CANONICAL_APPROVAL_MODES: ApprovalMode[] = ['human', 'manager', 'dual'];
const HIGH_IMPACT_ACTIONS = new Set(['execute_transfer', 'export_document', 'release_funds', 'approve_payroll']);

export function compilePolicySource(source: string, options: CompileOptions = {}): CompileResult {
  const parsed = parsePolicySource(source);
  const diagnostics = new DiagnosticBag();
  for (const diagnostic of parsed.diagnostics) {
    diagnostics.add(diagnostic);
  }

  if (!('policy' in parsed) || !parsed.policy) {
    const report: CompileReport = {
      sourceName: options.sourceName,
      diagnostics: diagnostics.toArray(),
      summary: summarizeDiagnostics(options.sourceName, diagnostics.toArray())
    };
    return { ok: false, report };
  }

  const validation = validatePolicy(parsed.policy);
  for (const diagnostic of validation.diagnostics) {
    diagnostics.add(diagnostic);
  }

  const schemaReport = validateSchemaContracts(parsed.policy);
  for (const diagnostic of schemaDiagnosticsToCompilerDiagnostics(schemaReport)) {
    diagnostics.add(diagnostic);
  }

  for (const rule of parsed.policy.rules) {
    const semanticValidation = validateSemanticUsage(rule.when, defaultSemanticsCatalog);
    for (const diagnostic of semanticValidation.diagnostics) {
      diagnostics.add({ ...diagnostic, location: diagnostic.location ?? rule.sourceLocation });
    }
  }

  const allDiagnostics = diagnostics.toArray();
  const report: CompileReport = {
    sourceName: options.sourceName,
    diagnostics: allDiagnostics,
    summary: summarizeDiagnostics(options.sourceName, allDiagnostics)
  };

  if (allDiagnostics.some((item) => item.severity === 'error')) {
    return { ok: false, report };
  }

  const manifest = normalizePolicy(parsed.policy, options.stage ?? 'draft');
  const rego = emitRego(manifest);
  const complianceReport = buildComplianceReport(manifest);
  const graph = buildPermissionGraph(manifest, complianceReport);
  const runtimeConfig = buildRuntimeConfig(manifest);
  const uiMetadata = buildUiMetadata(manifest, graph);
  const domainModel = buildAgenticDomainModel(parsed.policy);
  const jsonSchemas = buildJsonSchemaCatalog();
  const riskMetadata = buildRiskMetadataArtifact(graph, complianceReport);
  const blastRadius = buildBlastRadiusReport({ manifest, graph });
  const reportWithMetadata: CompileReport & { metadata?: CompileReportV2Metadata } = {
    ...report,
    metadata: buildCompileReportV2Metadata({ manifest, graph, complianceReport, schemaReport, diagnostics: allDiagnostics })
  };

  return {
    ok: true,
    policy: parsed.policy,
    manifest,
    rego,
    complianceReport,
    graph,
    runtimeConfig,
    uiMetadata,
    domainModel,
    schemaReport,
    jsonSchemas,
    riskMetadata,
    blastRadius,
    report: reportWithMetadata
  };
}

export function normalizePolicy(policy: PolicyDocument, stage: PromotionStage = 'draft'): NormalizedManifest {
  const rules = policy.rules.map((rule, index) => ({
    id: `${sanitizeIdentifier(policy.policyName)}.${sanitizeIdentifier(rule.name)}.${index + 1}`,
    name: rule.name,
    effect: rule.effect,
    target: {
      actions: [...new Set(rule.target.actions)].sort(),
      resources: [...new Set(rule.target.resources)].sort()
    },
    when: normalizeCondition(rule.when),
    require: normalizeRequirements(rule.require),
    reason: rule.reason,
    tags: [...new Set(rule.tags)].sort()
  }));

  const approvalRules = rules
    .map((rule) => {
      const approvalRequirements = rule.require.filter((item) => item.kind === 'approval');
      if (approvalRequirements.length === 0) {
        return undefined;
      }
      const workflows = approvalRequirements.map((item) => parseApprovalRequirementSpec(item.mode));
      const audit = rule.require.find((item) => item.kind === 'audit');
      return {
        ruleId: rule.id,
        ruleName: rule.name,
        modes: [...new Set(workflows.map((item) => item.canonicalMode))].sort(),
        minimumAuditLevel: audit?.kind === 'audit' ? audit.level : undefined,
        workflows
      };
    })
    .filter(Boolean) as NonNullable<NormalizedManifest['approvalModel']>['rulesRequiringApproval'];

  return {
    schemaVersion: 'aipc.manifest.v0.5',
    sourceSchemaVersion: policy.schemaVersion ?? 'aipl.v0',
    policyName: policy.policyName,
    version: policy.version,
    defaultEffect: policy.defaultEffect,
    semantics: {
      orderedEnums: defaultSemanticsCatalog.fields
        .flatMap((field) => field.spec.kind === 'ordered-enum' ? [{ path: field.path, name: field.spec.name, values: [...field.spec.values] }] : [])
    },
    approvalModel: {
      modes: [...new Set(approvalRules.flatMap((rule) => rule.modes))].sort(),
      rulesRequiringApproval: approvalRules
    },
    lifecycle: {
      currentStage: stage,
      allowedDecisionStages: [stage],
      promotionRequiredForProduction: true
    },
    precedenceModel: {
      strategy: 'most_specific_wins_deny_tiebreak',
      description: 'The most specific matched rule wins. Specificity increases with tighter conditions and stronger requirements. Deny wins ties.'
    },
    agentic: buildAgenticModel(policy),
    rules
  };
}

function buildAgenticModel(policy: PolicyDocument): NormalizedAgenticModel {
  const blocks = policy.agenticBlocks ?? [];
  const byKind = (kind: AgenticBlock['kind']): AgenticBlock[] => blocks.filter((block) => block.kind === kind);

  return {
    schemaVersion: 'aipc.agentic-model.v0.1',
    declaredBlockCount: blocks.length,
    systems: byKind('ai_system'),
    agents: byKind('agent'),
    tools: byKind('tool'),
    dataSources: byKind('data_source'),
    actions: byKind('action'),
    approvalWorkflows: byKind('approval_workflow'),
    evidencePolicies: byKind('evidence_policy'),
    memoryPolicies: byKind('memory_policy'),
    incidentPolicies: byKind('incident_policy'),
    deployments: byKind('deployment'),
    regulatoryProfiles: byKind('regulatory_profile')
  };
}

export function validatePolicy(policy: PolicyDocument): ValidationResult {
  const diagnostics = new DiagnosticBag();
  const ruleNames = new Set<string>();

  if (!/^\d+\.\d+\.\d+$/.test(policy.version)) {
    diagnostics.warning('AIPC200', `Policy version '${policy.version}' is not semver-like (expected x.y.z).`);
  }

  if (policy.schemaVersion === 'aipl.v1' && (policy.agenticBlocks ?? []).length === 0) {
    diagnostics.warning('AIPC217', 'Policy declares AIPL v1 but does not declare any agent-native blocks yet.');
  }

  const agenticNames = new Map<string, AgenticBlock>();
  for (const block of policy.agenticBlocks ?? []) {
    const key = `${block.kind}:${block.name}`;
    if (agenticNames.has(key)) {
      diagnostics.error('AIPC218', `Duplicate AIPL v1 ${block.kind} block named '${block.name}'.`, block.sourceLocation);
    }
    agenticNames.set(key, block);
    if (block.kind === 'agent' && !('owner' in block.fields)) {
      diagnostics.warning('AIPC219', `Agent '${block.name}' has no owner field. Premium agent governance should name an accountable owner.`, block.sourceLocation);
    }
    if (block.kind === 'tool' && !('risk' in block.fields)) {
      diagnostics.warning('AIPC220', `Tool '${block.name}' has no risk field. Runtime enforcement and blast-radius scoring need tool risk metadata.`, block.sourceLocation);
    }
  }

  for (const rule of policy.rules) {
    if (ruleNames.has(rule.name)) {
      diagnostics.error('AIPC201', `Duplicate rule name '${rule.name}'.`, rule.sourceLocation);
    }
    ruleNames.add(rule.name);

    if (rule.target.actions.length === 0) {
      diagnostics.error('AIPC202', `Rule '${rule.name}' must target at least one action.`, rule.sourceLocation);
    }

    if (rule.target.resources.length === 0) {
      diagnostics.error('AIPC203', `Rule '${rule.name}' must target at least one resource.`, rule.sourceLocation);
    }

    const approvals = rule.require.filter((item) => item.kind === 'approval');
    const audits = rule.require.filter((item) => item.kind === 'audit');

    for (const requirement of rule.require) {
      if (requirement.kind === 'max_risk' && rule.when && !conditionContainsRiskComparison(rule.when)) {
        diagnostics.warning(
          'AIPC204',
          `Rule '${rule.name}' has max_risk('${requirement.level}') but no explicit risk comparison in 'when'; runtime enforcement will rely only on the requirement guard.`,
          rule.sourceLocation
        );
      }
      if (requirement.kind === 'approval') {
        const approvalSpec = parseApprovalRequirementSpec(requirement.mode);
        if (!CANONICAL_APPROVAL_MODES.includes(approvalSpec.canonicalMode as ApprovalMode) && approvalSpec.canonicalMode !== 'multi') {
          diagnostics.warning(
            'AIPC207',
            `Rule '${rule.name}' uses approval mode '${requirement.mode}'. Prefer canonical approval modes: human, manager, dual, or multi:<role1>+<role2>.`,
            rule.sourceLocation
          );
        }
        if (approvalSpec.roles.length === 0) {
          diagnostics.error('AIPC212', `Rule '${rule.name}' defines an approval requirement without any approver roles.`, rule.sourceLocation);
        }
        if (approvalSpec.kind === 'multi' && approvalSpec.roles.length < 2) {
          diagnostics.error('AIPC213', `Rule '${rule.name}' uses a multi-step approval but defines fewer than two roles.`, rule.sourceLocation);
        }
        if (approvalSpec.kind === 'dual' && approvalSpec.roles.length < 2) {
          diagnostics.error('AIPC214', `Rule '${rule.name}' uses dual-control but defines fewer than two approver roles.`, rule.sourceLocation);
        }
        if (approvalSpec.kind === 'dual' && new Set(approvalSpec.roles).size !== approvalSpec.roles.length) {
          diagnostics.error('AIPC215', `Rule '${rule.name}' uses duplicate roles inside a dual-control approval path.`, rule.sourceLocation);
        }
        if (rule.effect === 'allow') {
          diagnostics.info(
            'AIPC208',
            `Rule '${rule.name}' is allow-gated by approval('${requirement.mode}'). This is buyer-grade for high-impact actions, but remember to model who grants the approval in downstream runtime contexts.`,
            rule.sourceLocation
          );
        }
      }
    }

    if (new Set(approvals.map((item) => item.mode)).size !== approvals.length) {
      diagnostics.warning('AIPC209', `Rule '${rule.name}' repeats the same approval mode more than once.`, rule.sourceLocation);
    }

    if (rule.effect === 'allow' && rule.target.actions.some((action) => HIGH_IMPACT_ACTIONS.has(action)) && approvals.length === 0) {
      diagnostics.warning(
        'AIPC210',
        `Rule '${rule.name}' allows a high-impact action without any explicit approval requirement. For premium buyer posture, model who authorizes the action.`,
        rule.sourceLocation
      );
    }

    if (rule.effect === 'allow' && audits.length === 0) {
      diagnostics.warning(
        'AIPC211',
        `Rule '${rule.name}' allows access or execution without an audit requirement. Consider at least audit('standard') for buyer-grade traceability.`,
        rule.sourceLocation
      );
    }

    if (rule.effect === 'deny' && !rule.reason) {
      diagnostics.warning('AIPC216', `Rule '${rule.name}' denies an action without an explanatory reason. Premium buyer posture benefits from explicit rationale.`, rule.sourceLocation);
    }
  }

  const fingerprints = new Map<string, PolicyRule>();
  for (const rule of policy.rules) {
    const fingerprint = JSON.stringify({
      actions: [...rule.target.actions].sort(),
      resources: [...rule.target.resources].sort(),
      when: normalizeCondition(rule.when),
      require: normalizeRequirements(rule.require)
    });

    const existing = fingerprints.get(fingerprint);
    if (existing && existing.effect !== rule.effect) {
      diagnostics.warning(
        'AIPC205',
        `Rules '${existing.name}' and '${rule.name}' have identical scope and conditions but opposite effects. Rule ordering may become strategically important.`,
        rule.sourceLocation
      );
    }

    fingerprints.set(fingerprint, rule);
  }

  for (let index = 0; index < policy.rules.length; index += 1) {
    for (let compareIndex = index + 1; compareIndex < policy.rules.length; compareIndex += 1) {
      const left = policy.rules[index];
      const right = policy.rules[compareIndex];
      if (left.effect === right.effect) {
        continue;
      }
      if (!targetsOverlap(left, right)) {
        continue;
      }
      if (!conditionsPotentiallyOverlap(left.when, right.when)) {
        continue;
      }
      diagnostics.warning(
        'AIPC206',
        `Rules '${left.name}' and '${right.name}' may overlap on the same decision surface with opposite effects. Review precedence and make the split explicit.`,
        right.sourceLocation
      );
    }
  }

  return { diagnostics: diagnostics.toArray() };
}

function conditionContainsRiskComparison(expr: ConditionExpression): boolean {
  if (expr.kind === 'comparison' && expr.left.kind === 'reference' && expr.left.path.join('.') === 'context.risk_level') {
    return true;
  }
  if (expr.kind === 'all' || expr.kind === 'any') {
    return expr.operands.some(conditionContainsRiskComparison);
  }
  if (expr.kind === 'not') {
    return conditionContainsRiskComparison(expr.operand);
  }
  return false;
}

function normalizeCondition(condition: ConditionExpression | undefined): ConditionExpression | undefined {
  if (!condition) {
    return undefined;
  }

  if (condition.kind === 'all' || condition.kind === 'any') {
    return {
      kind: condition.kind,
      operands: condition.operands.map(normalizeCondition).filter(Boolean) as ConditionExpression[]
    };
  }

  if (condition.kind === 'not') {
    return {
      kind: 'not',
      operand: normalizeCondition(condition.operand) as ConditionExpression
    };
  }

  return {
    ...condition,
    left: normalizeValue(condition.left),
    right: normalizeValue(condition.right)
  };
}

function normalizeValue(value: ValueExpression): ValueExpression {
  if (value.kind === 'array') {
    return {
      kind: 'array',
      items: value.items.map(normalizeValue)
    };
  }

  if (value.kind === 'string' && riskRank.hasOwnProperty(value.value as RiskLevel)) {
    return { kind: 'string', value: value.value };
  }

  return value;
}

function normalizeRequirements(requirements: Requirement[]): Requirement[] {
  const unique = new Map<string, Requirement>();
  for (const requirement of requirements) {
    unique.set(JSON.stringify(requirement), requirement);
  }

  return [...unique.values()].sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
}

function sanitizeIdentifier(value: string): string {
  return value.replace(/[^a-zA-Z0-9_]+/g, '_').replace(/^_+|_+$/g, '').toLowerCase();
}

function targetsOverlap(left: PolicyRule, right: PolicyRule): boolean {
  return intersects(left.target.actions, right.target.actions) && intersects(left.target.resources, right.target.resources);
}

function intersects(left: string[], right: string[]): boolean {
  const rightSet = new Set(right);
  return left.some((item) => rightSet.has(item));
}

function conditionsPotentiallyOverlap(left: ConditionExpression | undefined, right: ConditionExpression | undefined): boolean {
  if (!left || !right) {
    return true;
  }
  return JSON.stringify(normalizeCondition(left)) === JSON.stringify(normalizeCondition(right));
}
