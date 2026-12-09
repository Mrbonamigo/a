import { AgenticBlock, AiplValue, NormalizedManifest, PolicyDocument, PromotionStage } from '../../aipl-ast/src';
import { Diagnostic, SourceLocation } from '../../shared/src';

export type SchemaContractVersion = 'aipc.schema-contracts.v1';
export type ContractSeverity = 'info' | 'warning' | 'error' | 'blocker';
export type AgentAutonomy = 'assistive' | 'draft_only' | 'supervised' | 'semi_autonomous' | 'autonomous';
export type ToolRiskCategory = 'read_only' | 'write' | 'external_send' | 'code_exec' | 'data_export' | 'financial' | 'identity' | 'admin' | 'low' | 'medium' | 'high' | 'critical';
export type EvidenceRedactionProfile = 'full_internal' | 'buyer_safe' | 'counsel' | 'regulator' | 'minimal';

export interface SchemaDiagnostic {
  code: string;
  severity: ContractSeverity;
  message: string;
  entityKind?: string;
  entityName?: string;
  field?: string;
  location?: SourceLocation;
}

export interface SchemaValidationReport {
  schemaVersion: SchemaContractVersion;
  policyName: string;
  policyVersion: string;
  sourceSchemaVersion: string;
  summary: {
    entityCount: number;
    blockerCount: number;
    errorCount: number;
    warningCount: number;
    infoCount: number;
    compatibility: 'v0_legacy' | 'v1_agent_native';
  };
  diagnostics: SchemaDiagnostic[];
  compatibilityMatrix: SchemaCompatibilityEntry[];
}

export interface SchemaCompatibilityEntry {
  layer: 'parser' | 'schema' | 'compiler' | 'runtime' | 'ui' | 'ledger' | 'exports';
  v0Behavior: string;
  v1Behavior: string;
  compatibility: 'preserved' | 'expanded' | 'requires_migration';
}

export interface AISystemContract {
  name: string;
  owner: string;
  department?: string;
  stage: PromotionStage | string;
  riskClass: string;
  regulatoryProfile?: string;
}

export interface AgentContract {
  name: string;
  owner: string;
  autonomy: AgentAutonomy | string;
  tools: string[];
  allowedActions: string[];
  forbiddenActions: string[];
  approvals: string[];
  evidence: string[];
  blastRadius?: Record<string, AiplValue>;
}

export interface ToolContract {
  name: string;
  kind: string;
  server?: string;
  risk: ToolRiskCategory | string;
  actions: string[];
  dataAccess: string[];
  requiresApproval?: string | boolean;
  trustStatus?: 'trusted' | 'allowlisted' | 'untrusted' | string;
}

export interface DataSourceContract {
  name: string;
  classification: string;
  fields: string[];
  pii: boolean;
  retention?: string | number;
  allowedAgents: string[];
}

export interface ActionSurfaceContract {
  name: string;
  kind: string;
  risk: string;
  external: boolean;
  approvalWorkflow?: string;
  evidencePolicy?: string;
}

export interface ApprovalWorkflowContract {
  name: string;
  mode: string;
  roles: string[];
  timeoutMinutes?: number;
  expiry?: string;
  evidenceRequired: string[];
}

export interface EvidencePolicyContract {
  name: string;
  logPrompts?: boolean;
  logToolCalls?: boolean;
  hashInputs?: boolean;
  retentionDays?: number;
  redactionProfile: EvidenceRedactionProfile | string;
}

export interface MemoryPolicyContract {
  name: string;
  scope: string;
  allowedFields: string[];
  forbiddenFields: string[];
  ttl?: string | number;
  poisoningChecks?: string[];
}

export interface IncidentPolicyContract {
  name: string;
  triggers: string[];
  severity: string;
  owner: string;
  reconstructionRequired: boolean;
  exportPacket?: string;
}

export interface DeploymentContract {
  name: string;
  stage: PromotionStage | string;
  allowedDecisionStages: string[];
  failMode: 'closed' | 'open' | string;
  rollout?: string;
  rollback?: string;
}

export interface RegulatoryProfileContract {
  name: string;
  jurisdictions: string[];
  frameworks: string[];
  riskType?: string;
  evidenceLevel: string;
}

export interface AgenticDomainModel {
  schemaVersion: SchemaContractVersion;
  policyName: string;
  policyVersion: string;
  aiSystems: AISystemContract[];
  agents: AgentContract[];
  tools: ToolContract[];
  dataSources: DataSourceContract[];
  actionSurfaces: ActionSurfaceContract[];
  approvalWorkflows: ApprovalWorkflowContract[];
  evidencePolicies: EvidencePolicyContract[];
  memoryPolicies: MemoryPolicyContract[];
  incidentPolicies: IncidentPolicyContract[];
  deployments: DeploymentContract[];
  regulatoryProfiles: RegulatoryProfileContract[];
}

export interface JsonSchemaDocument {
  $schema: 'https://json-schema.org/draft/2020-12/schema';
  $id: string;
  title: string;
  type: 'object';
  required?: string[];
  properties: Record<string, unknown>;
  additionalProperties?: boolean;
}

const REQUIRED_FIELDS: Record<AgenticBlock['kind'], string[]> = {
  ai_system: ['owner', 'stage', 'risk_class'],
  agent: ['owner', 'autonomy', 'tools'],
  tool: ['kind', 'risk', 'actions'],
  data_source: ['classification', 'fields', 'allowed_agents'],
  action: ['kind', 'risk'],
  approval_workflow: ['mode', 'roles', 'evidence_required'],
  evidence_policy: ['redaction_profile'],
  memory_policy: ['scope', 'allowed_fields', 'forbidden_fields'],
  incident_policy: ['triggers', 'severity', 'owner', 'reconstruction_required'],
  deployment: ['stage', 'allowed_decision_stages', 'fail_mode'],
  regulatory_profile: ['jurisdictions', 'frameworks', 'evidence_level']
};

const FIELD_ALIASES: Record<string, string> = {
  risk_class: 'riskClass',
  regulatory_profile: 'regulatoryProfile',
  allowed_actions: 'allowedActions',
  forbidden_actions: 'forbiddenActions',
  data_access: 'dataAccess',
  requires_approval: 'requiresApproval',
  trust_status: 'trustStatus',
  allowed_agents: 'allowedAgents',
  approval_workflow: 'approvalWorkflow',
  evidence_policy: 'evidencePolicy',
  log_prompts: 'logPrompts',
  log_tool_calls: 'logToolCalls',
  hash_inputs: 'hashInputs',
  retention_days: 'retentionDays',
  redaction_profile: 'redactionProfile',
  allowed_fields: 'allowedFields',
  forbidden_fields: 'forbiddenFields',
  poisoning_checks: 'poisoningChecks',
  reconstruction_required: 'reconstructionRequired',
  export_packet: 'exportPacket',
  allowed_decision_stages: 'allowedDecisionStages',
  fail_mode: 'failMode',
  risk_type: 'riskType',
  evidence_level: 'evidenceLevel',
  timeout_minutes: 'timeoutMinutes'
};

export function buildSchemaCompatibilityMatrix(): SchemaCompatibilityEntry[] {
  return [
    {
      layer: 'parser',
      v0Behavior: 'Parses legacy policy/rule syntax and infers aipl.v0 when no agent-native blocks are present.',
      v1Behavior: 'Parses agent-native blocks while preserving policy/rule syntax.',
      compatibility: 'preserved'
    },
    {
      layer: 'schema',
      v0Behavior: 'Legacy policies validate through policy/rule contracts only.',
      v1Behavior: 'Agent-native entities receive required-field, reference and severity-taxonomy validation.',
      compatibility: 'expanded'
    },
    {
      layer: 'compiler',
      v0Behavior: 'Emits manifest, Rego, compliance and compile report.',
      v1Behavior: 'Adds domain model, graph, runtime config and UI metadata artifacts.',
      compatibility: 'expanded'
    },
    {
      layer: 'runtime',
      v0Behavior: 'Evaluates normalized rules with approval, audit and risk requirements.',
      v1Behavior: 'Keeps rule behavior and receives agent/tool metadata for future enforcement fabrics.',
      compatibility: 'preserved'
    },
    {
      layer: 'ui',
      v0Behavior: 'No first-class UI contract.',
      v1Behavior: 'Compiler emits UI metadata for Policy Studio, Agent Graph, Plan Review and Evidence Room.',
      compatibility: 'expanded'
    },
    {
      layer: 'ledger',
      v0Behavior: 'Ledger can record policy decision evidence.',
      v1Behavior: 'Evidence policies and agent/tool metadata become ledger context.',
      compatibility: 'expanded'
    },
    {
      layer: 'exports',
      v0Behavior: 'Diligence and compliance exports remain available.',
      v1Behavior: 'Exports can include schema contract report and graph artifacts.',
      compatibility: 'expanded'
    }
  ];
}

export function buildAgenticDomainModel(policy: PolicyDocument): AgenticDomainModel {
  const blocks = policy.agenticBlocks ?? [];
  const byKind = (kind: AgenticBlock['kind']) => blocks.filter((block) => block.kind === kind);
  const convert = <T>(block: AgenticBlock): T => ({ name: block.name, ...normalizeFieldNames(block.fields) } as T);

  return {
    schemaVersion: 'aipc.schema-contracts.v1',
    policyName: policy.policyName,
    policyVersion: policy.version,
    aiSystems: byKind('ai_system').map((block) => convert<AISystemContract>(block)),
    agents: byKind('agent').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        owner: stringValue(fields.owner),
        autonomy: stringValue(fields.autonomy),
        tools: stringArray(fields.tools),
        allowedActions: stringArray(fields.allowedActions),
        forbiddenActions: stringArray(fields.forbiddenActions),
        approvals: stringArray(fields.approvals ?? fields.approvalRequiredFor),
        evidence: stringArray(fields.evidence),
        blastRadius: objectValue(fields.blastRadius)
      };
    }),
    tools: byKind('tool').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        kind: stringValue(fields.kind),
        server: optionalString(fields.server),
        risk: stringValue(fields.risk),
        actions: stringArray(fields.actions),
        dataAccess: stringArray(fields.dataAccess),
        requiresApproval: fields.requiresApproval as ToolContract['requiresApproval'],
        trustStatus: optionalString(fields.trustStatus) as ToolContract['trustStatus']
      };
    }),
    dataSources: byKind('data_source').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        classification: stringValue(fields.classification),
        fields: stringArray(fields.fields),
        pii: booleanValue(fields.pii),
        retention: fields.retention as string | number | undefined,
        allowedAgents: stringArray(fields.allowedAgents)
      };
    }),
    actionSurfaces: byKind('action').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        kind: stringValue(fields.kind),
        risk: stringValue(fields.risk),
        external: booleanValue(fields.external),
        approvalWorkflow: optionalString(fields.approvalWorkflow),
        evidencePolicy: optionalString(fields.evidencePolicy)
      };
    }),
    approvalWorkflows: byKind('approval_workflow').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        mode: stringValue(fields.mode),
        roles: stringArray(fields.roles),
        timeoutMinutes: numberValue(fields.timeoutMinutes),
        expiry: optionalString(fields.expiry),
        evidenceRequired: stringArray(fields.evidenceRequired)
      };
    }),
    evidencePolicies: byKind('evidence_policy').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        logPrompts: optionalBoolean(fields.logPrompts),
        logToolCalls: optionalBoolean(fields.logToolCalls),
        hashInputs: optionalBoolean(fields.hashInputs),
        retentionDays: numberValue(fields.retentionDays),
        redactionProfile: stringValue(fields.redactionProfile)
      };
    }),
    memoryPolicies: byKind('memory_policy').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        scope: stringValue(fields.scope),
        allowedFields: stringArray(fields.allowedFields),
        forbiddenFields: stringArray(fields.forbiddenFields),
        ttl: fields.ttl as string | number | undefined,
        poisoningChecks: stringArray(fields.poisoningChecks)
      };
    }),
    incidentPolicies: byKind('incident_policy').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        triggers: stringArray(fields.triggers),
        severity: stringValue(fields.severity),
        owner: stringValue(fields.owner),
        reconstructionRequired: booleanValue(fields.reconstructionRequired),
        exportPacket: optionalString(fields.exportPacket)
      };
    }),
    deployments: byKind('deployment').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        stage: stringValue(fields.stage),
        allowedDecisionStages: stringArray(fields.allowedDecisionStages),
        failMode: stringValue(fields.failMode),
        rollout: optionalString(fields.rollout),
        rollback: optionalString(fields.rollback)
      };
    }),
    regulatoryProfiles: byKind('regulatory_profile').map((block) => {
      const fields = normalizeFieldNames(block.fields);
      return {
        name: block.name,
        jurisdictions: stringArray(fields.jurisdictions),
        frameworks: stringArray(fields.frameworks),
        riskType: optionalString(fields.riskType),
        evidenceLevel: stringValue(fields.evidenceLevel)
      };
    })
  };
}

export function validateSchemaContracts(policy: PolicyDocument): SchemaValidationReport {
  const diagnostics: SchemaDiagnostic[] = [];
  const blocks = policy.agenticBlocks ?? [];
  const add = (diagnostic: SchemaDiagnostic): void => { diagnostics.push(diagnostic); };
  const namesByKind = new Map<string, Set<string>>();

  for (const block of blocks) {
    const set = namesByKind.get(block.kind) ?? new Set<string>();
    if (set.has(block.name)) {
      add({
        code: 'SCHEMA_DUPLICATE_ENTITY',
        severity: 'blocker',
        message: `Duplicate ${block.kind} '${block.name}' violates stable schema contracts.`,
        entityKind: block.kind,
        entityName: block.name,
        location: block.sourceLocation
      });
    }
    set.add(block.name);
    namesByKind.set(block.kind, set);

    for (const field of REQUIRED_FIELDS[block.kind]) {
      if (!hasField(block.fields, field)) {
        add({
          code: 'SCHEMA_REQUIRED_FIELD_MISSING',
          severity: requiredFieldSeverity(block.kind, field),
          message: `${block.kind} '${block.name}' is missing required field '${field}'.`,
          entityKind: block.kind,
          entityName: block.name,
          field,
          location: block.sourceLocation
        });
      }
    }
  }

  const toolNames = namesByKind.get('tool') ?? new Set<string>();
  const workflowNames = namesByKind.get('approval_workflow') ?? new Set<string>();
  const dataSourceNames = namesByKind.get('data_source') ?? new Set<string>();

  for (const block of blocks.filter((item) => item.kind === 'agent')) {
    for (const tool of stringArray(block.fields.tools)) {
      if (!toolNames.has(tool)) {
        add({
          code: 'SCHEMA_AGENT_TOOL_REFERENCE_MISSING',
          severity: 'error',
          message: `Agent '${block.name}' references tool '${tool}' but no matching tool block exists.`,
          entityKind: 'agent',
          entityName: block.name,
          field: 'tools',
          location: block.sourceLocation
        });
      }
    }
    if (!hasField(block.fields, 'evidence') && !blocks.some((item) => item.kind === 'evidence_policy')) {
      add({
        code: 'SCHEMA_AGENT_EVIDENCE_POLICY_MISSING',
        severity: 'warning',
        message: `Agent '${block.name}' does not link to evidence metadata and no evidence_policy block exists. Evidence Room exports will be weaker.`,
        entityKind: 'agent',
        entityName: block.name,
        field: 'evidence',
        location: block.sourceLocation
      });
    }
  }

  for (const block of blocks.filter((item) => item.kind === 'tool')) {
    for (const dataSource of stringArray(block.fields.data_access)) {
      const normalized = dataSource.split('.')[0];
      if (dataSourceNames.size > 0 && !dataSourceNames.has(dataSource) && !dataSourceNames.has(normalized)) {
        add({
          code: 'SCHEMA_TOOL_DATA_REFERENCE_AMBIGUOUS',
          severity: 'warning',
          message: `Tool '${block.name}' references data access '${dataSource}' without an exact data_source block. Keep it explicit before buyer demos.`,
          entityKind: 'tool',
          entityName: block.name,
          field: 'data_access',
          location: block.sourceLocation
        });
      }
    }

    const requiresApproval = block.fields.requires_approval ?? block.fields.requiresApproval;
    if (typeof requiresApproval === 'string' && !workflowNames.has(requiresApproval.split('.').pop() ?? requiresApproval)) {
      add({
        code: 'SCHEMA_TOOL_APPROVAL_REFERENCE_MISSING',
        severity: 'error',
        message: `Tool '${block.name}' requires approval workflow '${requiresApproval}' but no matching workflow block exists.`,
        entityKind: 'tool',
        entityName: block.name,
        field: 'requires_approval',
        location: block.sourceLocation
      });
    }
  }

  if (policy.schemaVersion === 'aipl.v1' && blocks.length === 0) {
    add({
      code: 'SCHEMA_V1_WITHOUT_AGENTIC_BLOCKS',
      severity: 'warning',
      message: 'Policy declares aipl.v1 but no agent-native domain blocks are present.',
      entityKind: 'policy',
      entityName: policy.policyName
    });
  }

  return {
    schemaVersion: 'aipc.schema-contracts.v1',
    policyName: policy.policyName,
    policyVersion: policy.version,
    sourceSchemaVersion: policy.schemaVersion ?? 'aipl.v0',
    summary: {
      entityCount: blocks.length,
      blockerCount: diagnostics.filter((item) => item.severity === 'blocker').length,
      errorCount: diagnostics.filter((item) => item.severity === 'error').length,
      warningCount: diagnostics.filter((item) => item.severity === 'warning').length,
      infoCount: diagnostics.filter((item) => item.severity === 'info').length,
      compatibility: blocks.length > 0 || policy.schemaVersion === 'aipl.v1' ? 'v1_agent_native' : 'v0_legacy'
    },
    diagnostics,
    compatibilityMatrix: buildSchemaCompatibilityMatrix()
  };
}

export function schemaDiagnosticsToCompilerDiagnostics(report: SchemaValidationReport): Diagnostic[] {
  return report.diagnostics.map((item) => ({
    code: item.code,
    severity: item.severity === 'blocker' ? 'error' : item.severity,
    message: item.entityKind && item.entityName
      ? `[${item.entityKind}:${item.entityName}] ${item.message}`
      : item.message,
    location: item.location
  }));
}

export function buildJsonSchemaCatalog(): Record<string, JsonSchemaDocument> {
  const scalarArray = { type: 'array', items: { type: 'string' } };
  return {
    agent: objectSchema('AIPC Agent Contract', ['name', 'owner', 'autonomy', 'tools'], {
      name: { type: 'string' }, owner: { type: 'string' }, autonomy: { type: 'string' }, tools: scalarArray,
      allowedActions: scalarArray, forbiddenActions: scalarArray, approvals: scalarArray, evidence: scalarArray
    }),
    tool: objectSchema('AIPC Tool Contract', ['name', 'kind', 'risk', 'actions'], {
      name: { type: 'string' }, kind: { type: 'string' }, risk: { type: 'string' }, actions: scalarArray,
      dataAccess: scalarArray, requiresApproval: { oneOf: [{ type: 'string' }, { type: 'boolean' }] }
    }),
    approvalWorkflow: objectSchema('AIPC Approval Workflow Contract', ['name', 'mode', 'roles', 'evidenceRequired'], {
      name: { type: 'string' }, mode: { type: 'string' }, roles: scalarArray, evidenceRequired: scalarArray,
      timeoutMinutes: { type: 'number' }
    }),
    normalizedManifest: objectSchema('AIPC Normalized Manifest', ['schemaVersion', 'policyName', 'version', 'defaultEffect', 'rules'], {
      schemaVersion: { type: 'string' }, sourceSchemaVersion: { type: 'string' }, policyName: { type: 'string' }, version: { type: 'string' },
      defaultEffect: { enum: ['allow', 'deny'] }, rules: { type: 'array' }, agentic: { type: 'object' }
    }),
    domainModel: objectSchema('AIPC Agentic Domain Model', ['schemaVersion', 'policyName', 'policyVersion'], {
      schemaVersion: { const: 'aipc.schema-contracts.v1' }, policyName: { type: 'string' }, policyVersion: { type: 'string' },
      agents: { type: 'array' }, tools: { type: 'array' }, dataSources: { type: 'array' }
    })
  };
}

export function validateNormalizedManifestContract(manifest: NormalizedManifest): SchemaDiagnostic[] {
  const diagnostics: SchemaDiagnostic[] = [];
  if (!manifest.schemaVersion || !manifest.policyName || !manifest.version) {
    diagnostics.push({ code: 'SCHEMA_MANIFEST_IDENTITY_INCOMPLETE', severity: 'blocker', message: 'Manifest must include schemaVersion, policyName and version.' });
  }
  if (!Array.isArray(manifest.rules)) {
    diagnostics.push({ code: 'SCHEMA_MANIFEST_RULES_NOT_ARRAY', severity: 'blocker', message: 'Manifest rules must be an array.' });
  }
  return diagnostics;
}

function objectSchema(title: string, required: string[], properties: Record<string, unknown>): JsonSchemaDocument {
  const id = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: `https://schemas.cyravon.internal/aipc/${id}.json`,
    title,
    type: 'object',
    required,
    properties,
    additionalProperties: true
  };
}

function hasField(fields: Record<string, AiplValue>, field: string): boolean {
  const alias = FIELD_ALIASES[field];
  return fields[field] !== undefined || (alias ? fields[alias] !== undefined : false);
}

function normalizeFieldNames(fields: Record<string, AiplValue>): Record<string, AiplValue> {
  const normalized: Record<string, AiplValue> = {};
  for (const [key, value] of Object.entries(fields)) {
    normalized[FIELD_ALIASES[key] ?? key] = value;
  }
  return normalized;
}

function requiredFieldSeverity(kind: AgenticBlock['kind'], field: string): ContractSeverity {
  if (kind === 'agent' && ['owner', 'tools'].includes(field)) return 'error';
  if (kind === 'tool' && ['kind', 'risk', 'actions'].includes(field)) return 'error';
  if (kind === 'approval_workflow' && ['mode', 'roles'].includes(field)) return 'error';
  if (kind === 'deployment' && field === 'fail_mode') return 'error';
  return 'warning';
}

function stringValue(value: AiplValue | undefined): string {
  return typeof value === 'string' ? value : '';
}

function optionalString(value: AiplValue | undefined): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function numberValue(value: AiplValue | undefined): number | undefined {
  return typeof value === 'number' ? value : undefined;
}

function booleanValue(value: AiplValue | undefined): boolean {
  return typeof value === 'boolean' ? value : false;
}

function optionalBoolean(value: AiplValue | undefined): boolean | undefined {
  return typeof value === 'boolean' ? value : undefined;
}

function objectValue(value: AiplValue | undefined): Record<string, AiplValue> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined;
}

function stringArray(value: AiplValue | undefined): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}
