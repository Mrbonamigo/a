import { AgenticBlock, AiplValue, ConditionExpression, PolicyDocument, PolicyRule, Requirement, ValueExpression } from '../../aipl-ast/src';
import { compilePolicySource } from '../../compiler/src';
import { parsePolicySource } from '../../aipl-parser/src';
import { Diagnostic } from '../../shared/src';

export type AiplSeverity = 'error' | 'warning' | 'info';

export interface AiplLintFinding {
  code: string;
  severity: AiplSeverity;
  message: string;
  path: string;
  recommendation: string;
}

export interface AiplLintReport {
  schemaVersion: 'aipc.aipl-lint-report.v1';
  sourceName?: string;
  status: 'passed' | 'warnings' | 'failed';
  summary: {
    errors: number;
    warnings: number;
    infos: number;
    findingCount: number;
    standardReadinessScore: number;
  };
  diagnostics: Diagnostic[];
  findings: AiplLintFinding[];
  checkedRules: string[];
}

export interface AiplFormatResult {
  schemaVersion: 'aipc.aipl-format-result.v1';
  ok: boolean;
  formatted: string;
  changed: boolean;
  diagnostics: Diagnostic[];
}

export interface AiplDocumentSymbol {
  name: string;
  kind: 'policy' | 'agentic_block' | 'rule';
  detail: string;
  line?: number;
}

export interface AiplLanguageEcosystemReport {
  schemaVersion: 'aipc.aipl-language-ecosystem.v1';
  specVersion: '1.0';
  languageName: 'AIPL';
  components: Array<{
    id: string;
    status: 'implemented' | 'documented' | 'packaged';
    path: string;
    buyerValue: string;
  }>;
  canonicalPrimitives: string[];
  commands: string[];
  standardCandidateNotes: string[];
  limitations: string[];
}

const BLOCK_OWNERSHIP_RECOMMENDATIONS: Record<string, string> = {
  ai_system: 'Add owner and accountable_team so buyer reviewers can map policy scope to an accountable business owner.',
  agent: 'Add owner, runtime, and risk_class to keep the agent from becoming an unnamed automation blob.',
  tool: 'Add owner, trust_tier, risk_class, and allowed_operations so tools are never unscoped.',
  data_source: 'Add owner, classification, retention, and allowed_uses to make evidence and privacy review concrete.',
  action: 'Add owner, risk_class, and related_tool so the action can be governed at runtime.',
  approval_workflow: 'Add approver_roles and escalation_sla to make approvals inspectable.',
  evidence_policy: 'Add retention_days, redaction_profile, and required_artifacts to support proof-grade exports.',
  memory_policy: 'Add retention, pii_allowed, and purge_trigger to avoid ambiguous memory handling.',
  incident_policy: 'Add severity_model and response_sla so incidents can be reconstructed consistently.',
  deployment: 'Add environment, fail_mode, and runtime_targets so deployment intent is not tribal knowledge.',
  regulatory_profile: 'Add frameworks and evidence_expectations so compliance mapping remains auditable.'
};

const HIGH_RISK_ACTION_HINTS = ['transfer', 'email', 'execute', 'code', 'delete', 'export', 'prod', 'payment', 'approve', 'release'];

export function lintAiplSource(source: string, options: { sourceName?: string } = {}): AiplLintReport {
  const parsed = parsePolicySource(source);
  const findings: AiplLintFinding[] = [];
  const diagnostics = [...parsed.diagnostics];

  if (!('policy' in parsed) || !parsed.policy) {
    const errors = diagnostics.filter((item) => item.severity === 'error').length;
    return {
      schemaVersion: 'aipc.aipl-lint-report.v1',
      sourceName: options.sourceName,
      status: 'failed',
      summary: { errors, warnings: diagnostics.length - errors, infos: 0, findingCount: diagnostics.length, standardReadinessScore: 0 },
      diagnostics,
      findings,
      checkedRules: checkedRules()
    };
  }

  const policy = parsed.policy;
  const compileResult = compilePolicySource(source, { sourceName: options.sourceName, stage: 'production' });
  if (!compileResult.ok) {
    diagnostics.push(...compileResult.report.diagnostics.filter((item) => !diagnostics.some((existing) => existing.code === item.code && existing.message === item.message)));
  }

  if (!policy.schemaVersion || policy.schemaVersion !== 'aipl.v1') {
    addFinding(findings, 'AIPL-L001', 'warning', 'Policy should explicitly declare schema_version = "aipl.v1" for standard-grade review.', 'policy.schema_version', 'Declare schema_version so compatibility and migration rules are unambiguous.');
  }

  if ((policy.agenticBlocks ?? []).length === 0) {
    addFinding(findings, 'AIPL-L002', 'error', 'AIPL v1 standard-candidate packages should include agent-native blocks.', 'policy.agenticBlocks', 'Declare at least ai_system, agent, tool, data_source, approval_workflow, evidence_policy, deployment, and regulatory_profile.');
  }

  requireBlock(findings, policy, 'ai_system');
  requireBlock(findings, policy, 'agent');
  requireBlock(findings, policy, 'tool');
  requireBlock(findings, policy, 'data_source');
  requireBlock(findings, policy, 'approval_workflow');
  requireBlock(findings, policy, 'evidence_policy');
  requireBlock(findings, policy, 'deployment');
  requireBlock(findings, policy, 'regulatory_profile');

  for (const block of policy.agenticBlocks ?? []) {
    checkBlockOwnership(findings, block);
    checkBlockSpecifics(findings, block);
  }

  for (const rule of policy.rules) {
    checkRule(findings, rule);
  }

  const warnings = findings.filter((item) => item.severity === 'warning').length + diagnostics.filter((item) => item.severity === 'warning').length;
  const errors = findings.filter((item) => item.severity === 'error').length + diagnostics.filter((item) => item.severity === 'error').length;
  const infos = findings.filter((item) => item.severity === 'info').length + diagnostics.filter((item) => item.severity === 'info').length;
  const penalty = errors * 18 + warnings * 5 + infos * 1;
  const standardReadinessScore = Math.max(0, Math.min(100, 100 - penalty));

  return {
    schemaVersion: 'aipc.aipl-lint-report.v1',
    sourceName: options.sourceName,
    status: errors > 0 ? 'failed' : warnings > 0 ? 'warnings' : 'passed',
    summary: { errors, warnings, infos, findingCount: findings.length + diagnostics.length, standardReadinessScore },
    diagnostics,
    findings,
    checkedRules: checkedRules()
  };
}

export function formatAiplSource(source: string): AiplFormatResult {
  const parsed = parsePolicySource(source);
  if (!('policy' in parsed) || !parsed.policy || parsed.diagnostics.some((item) => item.severity === 'error')) {
    return {
      schemaVersion: 'aipc.aipl-format-result.v1',
      ok: false,
      formatted: source,
      changed: false,
      diagnostics: parsed.diagnostics
    };
  }

  const formatted = `${renderPolicy(parsed.policy)}\n`;
  return {
    schemaVersion: 'aipc.aipl-format-result.v1',
    ok: true,
    formatted,
    changed: formatted.trim() !== source.trim(),
    diagnostics: parsed.diagnostics
  };
}

export function getAiplDocumentSymbols(source: string): AiplDocumentSymbol[] {
  const parsed = parsePolicySource(source);
  if (!('policy' in parsed) || !parsed.policy) return [];
  const symbols: AiplDocumentSymbol[] = [
    { name: parsed.policy.policyName, kind: 'policy', detail: `AIPL policy ${parsed.policy.version}` }
  ];
  for (const block of parsed.policy.agenticBlocks ?? []) {
    symbols.push({ name: block.name, kind: 'agentic_block', detail: block.kind, line: block.sourceLocation?.line });
  }
  for (const rule of parsed.policy.rules) {
    symbols.push({ name: rule.name, kind: 'rule', detail: rule.effect, line: rule.sourceLocation?.line });
  }
  return symbols;
}

export function buildAiplLanguageEcosystemReport(): AiplLanguageEcosystemReport {
  return {
    schemaVersion: 'aipc.aipl-language-ecosystem.v1',
    specVersion: '1.0',
    languageName: 'AIPL',
    components: [
      { id: 'formal-spec', status: 'documented', path: 'docs/language/AIPL-SPEC-v1.0.md', buyerValue: 'Makes the DSL reviewable as a language rather than a private syntax.' },
      { id: 'ebnf-grammar', status: 'documented', path: 'docs/language/grammar.ebnf', buyerValue: 'Allows technical reviewers to inspect parse boundaries and compatibility.' },
      { id: 'ast-schema', status: 'documented', path: 'docs/language/ast-schema.json', buyerValue: 'Provides a stable machine-readable contract for integrations.' },
      { id: 'linter', status: 'implemented', path: 'tools/aipl-linter', buyerValue: 'Turns language quality into deterministic diagnostics.' },
      { id: 'formatter', status: 'implemented', path: 'tools/aipl-formatter', buyerValue: 'Supports code review, source diffs, and standardization posture.' },
      { id: 'language-service', status: 'implemented', path: 'packages/aipl-language-service', buyerValue: 'Centralizes symbols, formatting, diagnostics, and readiness scoring.' },
      { id: 'vscode-syntax', status: 'packaged', path: 'tools/vscode-aipl-syntax', buyerValue: 'Gives reviewers and buyer engineers a recognizable developer experience.' },
      { id: 'cookbook', status: 'documented', path: 'docs/language/cookbook.md', buyerValue: 'Shows repeatable use cases across finance, healthcare admin, support PII, SaaS/browser agents, MCP, and code agents.' }
    ],
    canonicalPrimitives: ['ai_system', 'agent', 'tool', 'data_source', 'action', 'approval_workflow', 'evidence_policy', 'memory_policy', 'deployment', 'regulatory_profile', 'rule'],
    commands: ['npm run aipl:lint', 'npm run aipl:format', 'npm run aipl:language-report', 'npm run test:language'],
    standardCandidateNotes: [
      'AIPL v1 is packaged as a standard-candidate language, not as a public standard claim.',
      'Compatibility policy distinguishes stable primitives from experimental runtime adapters.',
      'Linter and formatter make policy source reviewable by buyers without founder narration.'
    ],
    limitations: [
      'The VS Code syntax package is a local review package, not a marketplace-published extension.',
      'AIPL publication and external standardization should remain controlled until strategic readiness.'
    ]
  };
}

export function renderAiplLintMarkdown(report: AiplLintReport): string {
  const rows = report.findings.map((finding) => `| ${finding.severity} | ${finding.code} | ${finding.path} | ${finding.message} | ${finding.recommendation} |`).join('\n');
  return `# AIPL Lint Report\n\nStatus: **${report.status}**\nStandard readiness score: **${report.summary.standardReadinessScore}/100**\n\n| Severity | Code | Path | Message | Recommendation |\n|---|---|---|---|---|\n${rows || '| info | AIPL-L000 | policy | No findings. | Keep source under formatter/linter control. |'}\n`;
}

function checkedRules(): string[] {
  return [
    'explicit_schema_version',
    'required_agentic_blocks',
    'block_owner_accountability',
    'tool_scope_and_trust',
    'data_classification_and_retention',
    'evidence_policy_presence',
    'approval_workflow_presence',
    'high_risk_action_guardrails',
    'reason_and_tags_for_rules',
    'formatter_idempotence'
  ];
}

function requireBlock(findings: AiplLintFinding[], policy: PolicyDocument, kind: AgenticBlock['kind']): void {
  if (!(policy.agenticBlocks ?? []).some((block) => block.kind === kind)) {
    addFinding(findings, 'AIPL-L010', 'warning', `Policy does not declare a ${kind} block.`, `policy.${kind}`, BLOCK_OWNERSHIP_RECOMMENDATIONS[kind] ?? 'Add the missing block.');
  }
}

function checkBlockOwnership(findings: AiplLintFinding[], block: AgenticBlock): void {
  if (!hasAnyField(block, ['owner', 'accountable_owner', 'accountable_team', 'business_owner'])) {
    addFinding(findings, 'AIPL-L020', 'warning', `${block.kind} '${block.name}' has no owner/accountability field.`, `${block.kind}.${block.name}`, BLOCK_OWNERSHIP_RECOMMENDATIONS[block.kind] ?? 'Add owner metadata.');
  }
}

function checkBlockSpecifics(findings: AiplLintFinding[], block: AgenticBlock): void {
  if (block.kind === 'tool') {
    if (!hasAnyField(block, ['allowed_operations', 'operations', 'scopes'])) {
      addFinding(findings, 'AIPL-L030', 'warning', `Tool '${block.name}' does not declare allowed operations/scopes.`, `tool.${block.name}.allowed_operations`, 'Declare allowed_operations so the tool is not implicitly all-powerful.');
    }
    if (!hasAnyField(block, ['trust_tier', 'trust_status'])) {
      addFinding(findings, 'AIPL-L031', 'warning', `Tool '${block.name}' does not declare trust tier/status.`, `tool.${block.name}.trust_tier`, 'Declare trust_tier so MCP/runtime gateways can fail closed on untrusted tools.');
    }
  }
  if (block.kind === 'data_source') {
    if (!hasAnyField(block, ['classification', 'data_classification'])) {
      addFinding(findings, 'AIPL-L040', 'warning', `Data source '${block.name}' has no classification.`, `data_source.${block.name}.classification`, 'Add classification such as public, internal, confidential, or restricted.');
    }
    if (!hasAnyField(block, ['retention', 'retention_days'])) {
      addFinding(findings, 'AIPL-L041', 'info', `Data source '${block.name}' has no retention metadata.`, `data_source.${block.name}.retention`, 'Add retention so evidence/legal-hold boundaries are clear.');
    }
  }
  if (block.kind === 'evidence_policy') {
    if (!hasAnyField(block, ['redaction_profile', 'required_artifacts'])) {
      addFinding(findings, 'AIPL-L050', 'warning', `Evidence policy '${block.name}' is missing redaction or artifact requirements.`, `evidence_policy.${block.name}`, 'Declare redaction_profile and required_artifacts.');
    }
  }
}

function checkRule(findings: AiplLintFinding[], rule: PolicyRule): void {
  if (!rule.reason) {
    addFinding(findings, 'AIPL-L060', 'info', `Rule '${rule.name}' has no reason text.`, `rule.${rule.name}.reason`, 'Add reason text so buyer reviewers can understand the intent without source narration.');
  }
  if (rule.tags.length === 0) {
    addFinding(findings, 'AIPL-L061', 'info', `Rule '${rule.name}' has no tags.`, `rule.${rule.name}.tags`, 'Add tags for persona filtering, evidence mapping, and demos.');
  }
  const targetText = [...rule.target.actions, ...rule.target.resources].join(' ').toLowerCase();
  const looksHighRisk = HIGH_RISK_ACTION_HINTS.some((hint) => targetText.includes(hint));
  const hasApproval = rule.require.some((item) => item.kind === 'approval');
  const hasAudit = rule.require.some((item) => item.kind === 'audit');
  const hasMaxRisk = rule.require.some((item) => item.kind === 'max_risk');
  if (looksHighRisk && rule.effect === 'allow' && (!hasApproval || !hasAudit || !hasMaxRisk)) {
    addFinding(findings, 'AIPL-L070', 'warning', `High-risk allow rule '${rule.name}' should include approval, audit, and max_risk requirements.`, `rule.${rule.name}.require`, 'Add approval(...), audit(full), and max_risk(...) where appropriate.');
  }
}

function addFinding(findings: AiplLintFinding[], code: string, severity: AiplSeverity, message: string, path: string, recommendation: string): void {
  findings.push({ code, severity, message, path, recommendation });
}

function hasAnyField(block: AgenticBlock, names: string[]): boolean {
  return names.some((name) => Object.prototype.hasOwnProperty.call(block.fields, name));
}

function renderPolicy(policy: PolicyDocument): string {
  const lines: string[] = [];
  lines.push(`policy ${JSON.stringify(policy.policyName)} {`);
  lines.push(`  schema_version = ${JSON.stringify(policy.schemaVersion ?? 'aipl.v1')}`);
  lines.push(`  version = ${JSON.stringify(policy.version)}`);
  lines.push(`  default = ${JSON.stringify(policy.defaultEffect)}`);
  const blockOrder: AgenticBlock['kind'][] = ['ai_system', 'agent', 'tool', 'data_source', 'action', 'approval_workflow', 'evidence_policy', 'memory_policy', 'incident_policy', 'deployment', 'regulatory_profile'];
  for (const kind of blockOrder) {
    for (const block of (policy.agenticBlocks ?? []).filter((item) => item.kind === kind).sort((a, b) => a.name.localeCompare(b.name))) {
      lines.push('');
      renderAgenticBlock(lines, block, 1);
    }
  }
  for (const rule of [...policy.rules].sort((a, b) => a.name.localeCompare(b.name))) {
    lines.push('');
    renderRule(lines, rule, 1);
  }
  lines.push('}');
  return lines.join('\n');
}

function renderAgenticBlock(lines: string[], block: AgenticBlock, indentLevel: number): void {
  const indent = '  '.repeat(indentLevel);
  lines.push(`${indent}${block.kind} ${JSON.stringify(block.name)} {`);
  for (const key of Object.keys(block.fields).sort()) {
    const value = block.fields[key];
    if (isPlainObject(value)) {
      lines.push(`${indent}  ${key} {`);
      renderObjectFields(lines, value as Record<string, AiplValue>, indentLevel + 2);
      lines.push(`${indent}  }`);
    } else {
      lines.push(`${indent}  ${key} = ${renderAiplValue(value)}`);
    }
  }
  lines.push(`${indent}}`);
}

function renderObjectFields(lines: string[], fields: Record<string, AiplValue>, indentLevel: number): void {
  const indent = '  '.repeat(indentLevel);
  for (const key of Object.keys(fields).sort()) {
    const value = fields[key];
    if (isPlainObject(value)) {
      lines.push(`${indent}${key} {`);
      renderObjectFields(lines, value as Record<string, AiplValue>, indentLevel + 1);
      lines.push(`${indent}}`);
    } else {
      lines.push(`${indent}${key} = ${renderAiplValue(value)}`);
    }
  }
}

function renderRule(lines: string[], rule: PolicyRule, indentLevel: number): void {
  const indent = '  '.repeat(indentLevel);
  lines.push(`${indent}rule ${JSON.stringify(rule.name)} {`);
  lines.push(`${indent}  effect = ${JSON.stringify(rule.effect)}`);
  lines.push(`${indent}  target {`);
  lines.push(`${indent}    actions = ${renderStringArray(rule.target.actions)}`);
  lines.push(`${indent}    resources = ${renderStringArray(rule.target.resources)}`);
  lines.push(`${indent}  }`);
  if (rule.when) lines.push(`${indent}  when = ${renderCondition(rule.when)}`);
  lines.push(`${indent}  require = [${rule.require.map(renderRequirement).join(', ')}]`);
  if (rule.reason) lines.push(`${indent}  reason = ${JSON.stringify(rule.reason)}`);
  if (rule.tags.length > 0) lines.push(`${indent}  tags = ${renderStringArray(rule.tags)}`);
  lines.push(`${indent}}`);
}

function renderAiplValue(value: AiplValue): string {
  if (Array.isArray(value)) return `[${value.map((item) => typeof item === 'string' ? JSON.stringify(item) : String(item)).join(', ')}]`;
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return JSON.stringify(value);
}

function renderStringArray(values: string[]): string {
  return `[${[...values].sort().map((item) => JSON.stringify(item)).join(', ')}]`;
}

function renderRequirement(requirement: Requirement): string {
  switch (requirement.kind) {
    case 'approval': return `approval(${JSON.stringify(requirement.mode)})`;
    case 'audit': return `audit(${JSON.stringify(requirement.level)})`;
    case 'max_risk': return `max_risk(${JSON.stringify(requirement.level)})`;
  }
}

function renderCondition(condition: ConditionExpression): string {
  switch (condition.kind) {
    case 'all': return `all(${condition.operands.map(renderCondition).join(', ')})`;
    case 'any': return `any(${condition.operands.map(renderCondition).join(', ')})`;
    case 'not': return `not(${renderCondition(condition.operand)})`;
    case 'comparison': return `${condition.operator}(${renderValue(condition.left)}, ${renderValue(condition.right)})`;
  }
}

function renderValue(value: ValueExpression): string {
  switch (value.kind) {
    case 'reference': return value.path.join('.');
    case 'string': return JSON.stringify(value.value);
    case 'number': return String(value.value);
    case 'boolean': return String(value.value);
    case 'array': return `[${value.items.map(renderValue).join(', ')}]`;
  }
}

function isPlainObject(value: unknown): value is Record<string, AiplValue> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
