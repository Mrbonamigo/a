import { parsePolicySource } from '../../aipl-parser/src';
import { ConditionExpression, PolicyDocument, Requirement, ValueExpression } from '../../aipl-ast/src';

export interface MigrationResult {
  ok: boolean;
  source?: string;
  diagnostics: Array<{ severity: string; code: string; message: string; location?: { line: number; column: number; offset?: number } }>;
}

export function migratePolicySourceToV1(source: string): MigrationResult {
  const parsed = parsePolicySource(source);
  if (!('policy' in parsed) || !parsed.policy || parsed.diagnostics.some((item) => item.severity === 'error')) {
    return { ok: false, diagnostics: parsed.diagnostics };
  }

  return {
    ok: true,
    source: renderV1Policy(parsed.policy),
    diagnostics: parsed.diagnostics
  };
}

export function renderV1Policy(policy: PolicyDocument): string {
  const systemName = `${policy.policyName}_system`;
  const deploymentName = `${policy.policyName}_deployment`;
  const lines: string[] = [];
  lines.push(`policy ${JSON.stringify(policy.policyName)} {`);
  lines.push(`  schema_version = "aipl.v1"`);
  lines.push(`  version = ${JSON.stringify(policy.version)}`);
  lines.push(`  default = ${JSON.stringify(policy.defaultEffect)}`);
  lines.push('');
  lines.push(`  ai_system ${JSON.stringify(systemName)} {`);
  lines.push('    owner = "unassigned_policy_owner"');
  lines.push('    department = "ai_platform"');
  lines.push('    stage = "draft"');
  lines.push('    risk_class = "medium"');
  lines.push(`    regulatory_profile = ${JSON.stringify(`${policy.policyName}_regulatory_profile`)}`);
  lines.push('  }');
  lines.push('');
  lines.push(`  deployment ${JSON.stringify(deploymentName)} {`);
  lines.push('    stage = "draft"');
  lines.push('    allowed_decision_stages = ["draft"]');
  lines.push('    fail_mode = "fail_closed_for_critical"');
  lines.push('    rollout = "manual"');
  lines.push('    rollback = "previous_version"');
  lines.push('  }');

  for (const rule of policy.rules) {
    lines.push('');
    lines.push(`  rule ${JSON.stringify(rule.name)} {`);
    lines.push(`    effect = ${JSON.stringify(rule.effect)}`);
    lines.push('    target {');
    lines.push(`      actions = ${renderStringArray(rule.target.actions)}`);
    lines.push(`      resources = ${renderStringArray(rule.target.resources)}`);
    lines.push('    }');
    if (rule.when) {
      lines.push(`    when = ${renderCondition(rule.when)}`);
    }
    if (rule.require.length > 0) {
      lines.push(`    require = [${rule.require.map(renderRequirement).join(', ')}]`);
    } else {
      lines.push('    require = []');
    }
    if (rule.reason) {
      lines.push(`    reason = ${JSON.stringify(rule.reason)}`);
    }
    if (rule.tags.length > 0) {
      lines.push(`    tags = ${renderStringArray(rule.tags)}`);
    }
    lines.push('  }');
  }

  lines.push('}');
  return `${lines.join('\n')}\n`;
}

function renderStringArray(values: string[]): string {
  return `[${values.map((value) => JSON.stringify(value)).join(', ')}]`;
}

function renderRequirement(requirement: Requirement): string {
  if (requirement.kind === 'approval') {
    return `approval(${JSON.stringify(requirement.mode)})`;
  }
  if (requirement.kind === 'audit') {
    return `audit(${JSON.stringify(requirement.level)})`;
  }
  return `max_risk(${JSON.stringify(requirement.level)})`;
}

function renderCondition(condition: ConditionExpression): string {
  if (condition.kind === 'all' || condition.kind === 'any') {
    return `${condition.kind}(${condition.operands.map(renderCondition).join(', ')})`;
  }
  if (condition.kind === 'not') {
    return `not(${renderCondition(condition.operand)})`;
  }
  return `${condition.operator}(${renderValue(condition.left)}, ${renderValue(condition.right)})`;
}

function renderValue(value: ValueExpression): string {
  if (value.kind === 'reference') {
    return value.path.join('.');
  }
  if (value.kind === 'string') {
    return JSON.stringify(value.value);
  }
  if (value.kind === 'number') {
    return String(value.value);
  }
  if (value.kind === 'boolean') {
    return value.value ? 'true' : 'false';
  }
  return `[${value.items.map(renderValue).join(', ')}]`;
}
