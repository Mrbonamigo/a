import { ConditionExpression, Requirement, RiskLevel, ValueExpression } from '../../aipl-ast/src';
import { Diagnostic, DiagnosticBag } from '../../shared/src';

export type SemanticPrimitive = 'string' | 'number' | 'boolean';

export interface OrderedEnumSpec {
  kind: 'ordered-enum';
  name: string;
  values: string[];
}

export interface SetEnumSpec {
  kind: 'set-enum';
  name: string;
  values: string[];
}

export interface PrimitiveSpec {
  kind: 'primitive';
  name: SemanticPrimitive;
}

export type SemanticSpec = OrderedEnumSpec | SetEnumSpec | PrimitiveSpec;

export interface SemanticField {
  path: string;
  spec: SemanticSpec;
  description: string;
}

export interface SemanticsCatalog {
  fields: SemanticField[];
}

export const defaultSemanticsCatalog: SemanticsCatalog = {
  fields: [
    {
      path: 'context.risk_level',
      spec: { kind: 'ordered-enum', name: 'risk_level', values: ['low', 'medium', 'high', 'critical'] },
      description: 'Canonical risk ordering used for escalation and guardrails.'
    },
    {
      path: 'data.classification',
      spec: { kind: 'ordered-enum', name: 'data_classification', values: ['public', 'internal', 'confidential', 'restricted', 'pii', 'secret'] },
      description: 'Data sensitivity ordering used for access and export controls.'
    },
    {
      path: 'audit.level',
      spec: { kind: 'ordered-enum', name: 'audit_level', values: ['none', 'standard', 'full'] },
      description: 'Audit coverage ordering used by runtime enforcement.'
    },
    {
      path: 'actor.role',
      spec: { kind: 'primitive', name: 'string' },
      description: 'Actor role identifier.'
    },
    {
      path: 'actor.department',
      spec: { kind: 'primitive', name: 'string' },
      description: 'Actor department identifier.'
    },
    {
      path: 'action',
      spec: { kind: 'primitive', name: 'string' },
      description: 'Requested action.'
    },
    {
      path: 'resource',
      spec: { kind: 'primitive', name: 'string' },
      description: 'Requested resource.'
    }
  ]
};

export interface SemanticValidationResult {
  diagnostics: Diagnostic[];
}

export interface SemanticDiffSignal {
  pathsTouched: string[];
  severityLift: number;
}

export function validateSemanticUsage(expr: ConditionExpression | undefined, catalog: SemanticsCatalog = defaultSemanticsCatalog): SemanticValidationResult {
  const diagnostics = new DiagnosticBag();
  if (!expr) {
    return { diagnostics: [] };
  }

  visitCondition(expr, (comparison) => {
    const leftRef = asReferencePath(comparison.left);
    const rightRef = asReferencePath(comparison.right);
    const leftField = leftRef ? getFieldSpec(leftRef, catalog) : undefined;
    const rightField = rightRef ? getFieldSpec(rightRef, catalog) : undefined;

    if (isOrderedOperator(comparison.operator)) {
      if (!leftField && !rightField) {
        diagnostics.warning(
          'AIPC300',
          `Ordered comparison '${comparison.operator}' is being used without semantic typing metadata. Prefer canonical ordered fields such as context.risk_level or data.classification.`
        );
        return;
      }

      const field = leftField ?? rightField;
      if (!field) {
        return;
      }

      if (field.spec.kind !== 'ordered-enum' && field.spec.kind !== 'primitive') {
        diagnostics.error(
          'AIPC301',
          `Field '${field.path}' does not support ordered comparison '${comparison.operator}'.`
        );
      }

      if (field.spec.kind === 'ordered-enum') {
        const literal = extractComparableLiteral(leftField ? comparison.right : comparison.left);
        if (literal && !field.spec.values.includes(String(literal))) {
          diagnostics.error(
            'AIPC302',
            `Value '${String(literal)}' is not valid for ordered enum '${field.spec.name}' on '${field.path}'. Allowed values: ${field.spec.values.join(', ')}.`
          );
        }
      }
    }

    if (comparison.operator === 'in') {
      const arrayExpr = comparison.right.kind === 'array' ? comparison.right : undefined;
      if (leftField?.spec.kind === 'ordered-enum' && arrayExpr) {
        for (const item of arrayExpr.items) {
          const literal = extractComparableLiteral(item);
          if (literal && !leftField.spec.values.includes(String(literal))) {
            diagnostics.error(
              'AIPC303',
              `Value '${String(literal)}' is not valid for enum '${leftField.spec.name}' on '${leftField.path}'. Allowed values: ${leftField.spec.values.join(', ')}.`
            );
          }
        }
      }
    }
  });

  return { diagnostics: diagnostics.toArray() };
}

export function extractSemanticDiffSignal(before: ConditionExpression | undefined, after: ConditionExpression | undefined): SemanticDiffSignal {
  const beforePaths = new Set<string>();
  const afterPaths = new Set<string>();
  if (before) {
    visitCondition(before, (comparison) => {
      const left = asReferencePath(comparison.left);
      const right = asReferencePath(comparison.right);
      if (left) beforePaths.add(left);
      if (right) beforePaths.add(right);
    });
  }
  if (after) {
    visitCondition(after, (comparison) => {
      const left = asReferencePath(comparison.left);
      const right = asReferencePath(comparison.right);
      if (left) afterPaths.add(left);
      if (right) afterPaths.add(right);
    });
  }

  const touched = [...new Set([...beforePaths, ...afterPaths])].sort();
  let severityLift = 0;
  if (touched.includes('context.risk_level')) severityLift += 1;
  if (touched.includes('data.classification')) severityLift += 1;
  return { pathsTouched: touched, severityLift };
}

export function requirementSecurityWeight(requirements: Requirement[]): number {
  let weight = 0;
  for (const requirement of requirements) {
    if (requirement.kind === 'approval') {
      weight += requirement.mode === 'dual' ? 3 : 2;
    }
    if (requirement.kind === 'audit') {
      weight += requirement.level === 'full' ? 2 : 1;
    }
    if (requirement.kind === 'max_risk') {
      weight += 2;
    }
  }
  return weight;
}

export const RISK_LEVEL_RANK: Readonly<Record<RiskLevel, number>> = Object.assign(Object.create(null), {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
});

export const DATA_CLASSIFICATION_RANK: Readonly<Record<string, number>> = Object.assign(Object.create(null), {
  public: 1,
  internal: 2,
  confidential: 3,
  restricted: 4,
  pii: 4,
  secret: 5
});

export const AUDIT_LEVEL_RANK: Readonly<Record<string, number>> = Object.assign(Object.create(null), {
  none: 0,
  standard: 1,
  full: 2
});

export type StrictEnumReason =
  | 'unknown_or_invalid_risk_level'
  | 'unknown_or_invalid_data_classification'
  | 'unknown_or_invalid_audit_level';

export function getRiskLevelRank(value: unknown): number | undefined {
  if (typeof value !== 'string') return undefined;
  return Object.prototype.hasOwnProperty.call(RISK_LEVEL_RANK, value)
    ? RISK_LEVEL_RANK[value as RiskLevel]
    : undefined;
}

export function getDataClassificationRank(value: unknown): number | undefined {
  if (typeof value !== 'string') return undefined;
  return Object.prototype.hasOwnProperty.call(DATA_CLASSIFICATION_RANK, value)
    ? DATA_CLASSIFICATION_RANK[value]
    : undefined;
}

export function getAuditLevelRank(value: unknown): number | undefined {
  if (typeof value !== 'string') return undefined;
  return Object.prototype.hasOwnProperty.call(AUDIT_LEVEL_RANK, value)
    ? AUDIT_LEVEL_RANK[value]
    : undefined;
}

export function getOrderedEnumRank(value: unknown, enumName: 'risk_level' | 'data_classification' | 'audit_level'): number | undefined {
  switch (enumName) {
    case 'risk_level':
      return getRiskLevelRank(value);
    case 'data_classification':
      return getDataClassificationRank(value);
    case 'audit_level':
      return getAuditLevelRank(value);
  }
}

export function compareOrderedEnumStrict(
  left: unknown,
  right: unknown,
  enumName: 'risk_level' | 'data_classification' | 'audit_level'
): { valid: true; comparison: number } | { valid: false; reason: StrictEnumReason } {
  const leftRank = getOrderedEnumRank(left, enumName);
  const rightRank = getOrderedEnumRank(right, enumName);
  if (leftRank === undefined || rightRank === undefined) {
    const reason: StrictEnumReason =
      enumName === 'risk_level'
        ? 'unknown_or_invalid_risk_level'
        : enumName === 'data_classification'
          ? 'unknown_or_invalid_data_classification'
          : 'unknown_or_invalid_audit_level';
    return { valid: false, reason };
  }
  return { valid: true, comparison: leftRank - rightRank };
}

export function compareOrderedEnum(left: unknown, right: unknown, enumName: 'risk_level' | 'data_classification' | 'audit_level'): number {
  const result = compareOrderedEnumStrict(left, right, enumName);
  if (result.valid) {
    return result.comparison;
  }
  const rightRank = getOrderedEnumRank(right, enumName);
  if (rightRank === undefined) {
    return Number.NaN;
  }
  // Fail closed when the runtime value is unknown/invalid: risk/classification escalate to +Infinity, audit drops to -Infinity.
  return enumName === 'audit_level' ? Number.NEGATIVE_INFINITY : Number.POSITIVE_INFINITY;
}

export function getOrderedValues(enumName: 'risk_level' | 'data_classification' | 'audit_level'): string[] {
  switch (enumName) {
    case 'risk_level':
      return ['low', 'medium', 'high', 'critical'];
    case 'data_classification':
      return ['public', 'internal', 'confidential', 'restricted', 'pii', 'secret'];
    case 'audit_level':
      return ['none', 'standard', 'full'];
  }
}

export function isRiskLevelValue(value: unknown): value is RiskLevel {
  return getRiskLevelRank(value) !== undefined;
}

function visitCondition(expr: ConditionExpression, visitor: (comparison: Extract<ConditionExpression, { kind: 'comparison' }>) => void): void {
  if (expr.kind === 'comparison') {
    visitor(expr);
    return;
  }
  if (expr.kind === 'not') {
    visitCondition(expr.operand, visitor);
    return;
  }
  for (const operand of expr.operands) {
    visitCondition(operand, visitor);
  }
}

function asReferencePath(value: ValueExpression): string | undefined {
  return value.kind === 'reference' ? value.path.join('.') : undefined;
}

function getFieldSpec(path: string, catalog: SemanticsCatalog): SemanticField | undefined {
  return catalog.fields.find((field) => field.path === path);
}

function isOrderedOperator(operator: string): boolean {
  return operator === 'lt' || operator === 'lte' || operator === 'gt' || operator === 'gte';
}

function extractComparableLiteral(value: ValueExpression): string | number | boolean | undefined {
  if (value.kind === 'string' || value.kind === 'number' || value.kind === 'boolean') {
    return value.value;
  }
  return undefined;
}
