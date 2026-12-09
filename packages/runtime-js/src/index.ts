import {
  AuditLevel,
  ConditionExpression,
  NormalizedManifest,
  NormalizedRule,
  parseApprovalRequirementSpec,
  PromotionStage,
  Requirement,
  ValueExpression
} from '../../aipl-ast/src';
import { compareOrderedEnumStrict } from '../../policy-semantics/src';
import {
  computeApprovalPayloadSha256,
  type SignedApprovalToken,
  verifyApprovalTokens
} from '../../security/src';

export interface RuntimeInput {
  action: string;
  resource: string;
  actor?: Record<string, unknown>;
  data?: Record<string, unknown>;
  context?: Record<string, unknown>;
  audit?: { level?: AuditLevel | string };
  approvals?: Record<string, boolean>;
  approvalTokens?: SignedApprovalToken[];
}

export interface RuleTrace {
  ruleId: string;
  ruleName: string;
  effect: 'allow' | 'deny';
  targetMatched: boolean;
  conditionMatched: boolean;
  requirementsSatisfied: boolean;
  matched: boolean;
  outcome: 'matched' | 'skipped_target' | 'skipped_condition' | 'skipped_requirement';
  specificityScore: number;
  reason?: string;
  tags: string[];
  requirementChecks: Array<{
    kind: string;
    passed: boolean;
    expected?: string;
    actual?: string;
    details?: string;
  }>;
}

export interface DecisionTrace {
  decisionId: string;
  policyName: string;
  policyVersion: string;
  finalEffect: 'allow' | 'deny';
  decisionMode: 'rule_match' | 'default_effect' | 'lifecycle_block';
  matchedAllow: string[];
  matchedDeny: string[];
  winningRules: string[];
  explanation: string;
  approvalsUsed: string[];
  approvalSummary: {
    provided: string[];
    requiredByMatchedRules: string[];
    status: 'satisfied' | 'missing' | 'not_applicable';
  };
  approvalVerificationMode: 'signed_tokens' | 'unsafe_simulation_only' | 'none_configured';
  validationReasons?: string[];
  lifecycleSummary: {
    manifestStage?: PromotionStage;
    requestedStage?: PromotionStage;
    allowed: boolean;
    reason: string;
  };
  precedenceSummary: {
    strategy: string;
    winningScore: number;
    candidateRules: Array<{ ruleId: string; effect: 'allow' | 'deny'; score: number }>;
  };
  traces: RuleTrace[];
  input: RuntimeInput;
}

export interface DecisionResult {
  allow: boolean;
  deny: boolean;
  matchedAllow: string[];
  matchedDeny: string[];
  finalEffect: 'allow' | 'deny';
}

export interface EvaluationOptions {
  enforcementStage?: PromotionStage;
  approvalSecret?: string;
  nowEpochSeconds?: number;
  approvalPayload?: unknown;
  allowUnsafeSelfAssertedApprovalsForSimulationOnly?: boolean;
}

export function evaluateManifest(manifest: NormalizedManifest, input: RuntimeInput, options: EvaluationOptions = {}): DecisionResult {
  const detailed = evaluateManifestDetailed(manifest, input, options);
  return {
    allow: detailed.finalEffect === 'allow',
    deny: detailed.finalEffect === 'deny',
    matchedAllow: detailed.matchedAllow,
    matchedDeny: detailed.matchedDeny,
    finalEffect: detailed.finalEffect
  };
}

export function evaluateManifestDetailed(manifest: NormalizedManifest, input: RuntimeInput, options: EvaluationOptions = {}): DecisionTrace {
  const requestedStage = options.enforcementStage;
  const manifestStage = manifest.lifecycle?.currentStage;
  const effectiveStage = requestedStage ?? manifestStage;
  const useUnsafeSimulation = Boolean(options.allowUnsafeSelfAssertedApprovalsForSimulationOnly) && effectiveStage !== 'production';
  const approvalVerificationMode: DecisionTrace['approvalVerificationMode'] = useUnsafeSimulation
    ? 'unsafe_simulation_only'
    : options.approvalSecret
      ? 'signed_tokens'
      : 'none_configured';
  const lifecycleAllowed = !requestedStage || !manifest.lifecycle || manifest.lifecycle.allowedDecisionStages.includes(requestedStage);

  if (!lifecycleAllowed) {
    return {
      decisionId: buildDecisionId(manifest, input),
      policyName: manifest.policyName,
      policyVersion: manifest.version,
      finalEffect: 'deny',
      decisionMode: 'lifecycle_block',
      matchedAllow: [],
      matchedDeny: [],
      winningRules: [],
      explanation: `Decision blocked because the manifest is staged for '${manifestStage}' and cannot be enforced for '${requestedStage}'.`,
      approvalsUsed: [],
      approvalSummary: {
        provided: [],
        requiredByMatchedRules: [],
        status: 'not_applicable'
      },
      approvalVerificationMode,
      lifecycleSummary: {
        manifestStage,
        requestedStage,
        allowed: false,
        reason: `Manifest stage '${manifestStage}' cannot serve requested enforcement stage '${requestedStage}'.`
      },
      precedenceSummary: {
        strategy: manifest.precedenceModel?.strategy ?? 'default_effect',
        winningScore: 0,
        candidateRules: []
      },
      traces: [],
      input
    };
  }

  const matchedAllow: string[] = [];
  const matchedDeny: string[] = [];
  const traces: RuleTrace[] = [];
  const validationReasons = new Set<string>();
  const verifiedApprovalRoles = new Set<string>();

  for (const rule of manifest.rules) {
    const targetMatched = targetMatches(rule, input);
    const specificityScore = computeRuleSpecificity(rule);
    if (!targetMatched) {
      traces.push({
        ruleId: rule.id,
        ruleName: rule.name,
        effect: rule.effect,
        targetMatched,
        conditionMatched: false,
        requirementsSatisfied: false,
        matched: false,
        outcome: 'skipped_target',
        specificityScore,
        reason: rule.reason,
        tags: rule.tags,
        requirementChecks: []
      });
      continue;
    }

    const conditionMatched = rule.when ? evaluateCondition(rule.when, input, validationReasons) : true;
    if (!conditionMatched) {
      traces.push({
        ruleId: rule.id,
        ruleName: rule.name,
        effect: rule.effect,
        targetMatched,
        conditionMatched,
        requirementsSatisfied: false,
        matched: false,
        outcome: 'skipped_condition',
        specificityScore,
        reason: rule.reason,
        tags: rule.tags,
        requirementChecks: []
      });
      continue;
    }

    const requirementChecks = evaluateRequirements(
      rule.require,
      input,
      options,
      useUnsafeSimulation,
      validationReasons,
      verifiedApprovalRoles
    );
    const requirementsSatisfied = requirementChecks.every((item) => item.passed);
    if (!requirementsSatisfied) {
      traces.push({
        ruleId: rule.id,
        ruleName: rule.name,
        effect: rule.effect,
        targetMatched,
        conditionMatched,
        requirementsSatisfied,
        matched: false,
        outcome: 'skipped_requirement',
        specificityScore,
        reason: rule.reason,
        tags: rule.tags,
        requirementChecks
      });
      continue;
    }

    if (rule.effect === 'allow') {
      matchedAllow.push(rule.id);
    } else {
      matchedDeny.push(rule.id);
    }

    traces.push({
      ruleId: rule.id,
      ruleName: rule.name,
      effect: rule.effect,
      targetMatched,
      conditionMatched,
      requirementsSatisfied,
      matched: true,
      outcome: 'matched',
      specificityScore,
      reason: rule.reason,
      tags: rule.tags,
      requirementChecks
    });
  }

  const usedDefault = matchedAllow.length === 0 && matchedDeny.length === 0;
  const matchedCandidates = traces.filter((item) => item.matched);
  const precedence = resolvePrecedence(manifest, matchedCandidates);
  const finalEffect = usedDefault ? manifest.defaultEffect : precedence.finalEffect;
  const approvalsUsed = useUnsafeSimulation
    ? Object.entries(input.approvals ?? {}).filter(([, passed]) => passed).map(([mode]) => mode).sort()
    : [...verifiedApprovalRoles].sort();
  const approvalChecks = traces
    .filter((item) => item.outcome === 'matched' || item.outcome === 'skipped_requirement')
    .flatMap((item) => item.requirementChecks)
    .filter((item) => item.kind === 'approval' && item.expected);
  const requiredByMatchedRules = approvalChecks.map((item) => item.expected as string).sort();
  const approvalStatus = approvalChecks.length === 0
    ? 'not_applicable'
    : approvalChecks.every((item) => item.passed)
      ? 'satisfied'
      : 'missing';

  return {
    decisionId: buildDecisionId(manifest, input),
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    finalEffect,
    decisionMode: usedDefault ? 'default_effect' : 'rule_match',
    matchedAllow,
    matchedDeny,
    winningRules: precedence.winningRules,
    explanation: buildExplanation(manifest, finalEffect, usedDefault, traces, approvalStatus, precedence),
    approvalsUsed,
    approvalSummary: {
      provided: approvalsUsed,
      requiredByMatchedRules,
      status: approvalStatus
    },
    approvalVerificationMode,
    validationReasons: validationReasons.size > 0 ? [...validationReasons].sort() : undefined,
    lifecycleSummary: {
      manifestStage,
      requestedStage,
      allowed: true,
      reason: requestedStage && manifestStage
        ? `Manifest stage '${manifestStage}' can satisfy requested enforcement stage '${requestedStage}'.`
        : 'No explicit enforcement stage gate was requested.'
    },
    precedenceSummary: {
      strategy: manifest.precedenceModel?.strategy ?? 'default_effect',
      winningScore: precedence.winningScore,
      candidateRules: matchedCandidates.map((item) => ({ ruleId: item.ruleId, effect: item.effect, score: item.specificityScore }))
    },
    traces,
    input
  };
}

function resolvePrecedence(manifest: NormalizedManifest, matchedCandidates: RuleTrace[]): { finalEffect: 'allow' | 'deny'; winningRules: string[]; winningScore: number } {
  if (matchedCandidates.length === 0) {
    return { finalEffect: manifest.defaultEffect, winningRules: [], winningScore: 0 };
  }

  const winningScore = Math.max(...matchedCandidates.map((item) => item.specificityScore));
  const winners = matchedCandidates.filter((item) => item.specificityScore === winningScore);
  const finalEffect = winners.some((item) => item.effect === 'deny') ? 'deny' : 'allow';
  return {
    finalEffect,
    winningRules: winners.map((item) => item.ruleId).sort(),
    winningScore
  };
}

function computeRuleSpecificity(rule: NormalizedRule): number {
  const actionWeight = Math.max(1, 6 - rule.target.actions.length);
  const resourceWeight = Math.max(1, 6 - rule.target.resources.length);
  const conditionWeight = conditionComplexity(rule.when);
  const requirementWeight = rule.require.reduce((total, requirement) => total + requirementSpecificity(requirement), 0);
  return actionWeight + resourceWeight + conditionWeight + requirementWeight;
}

function conditionComplexity(expr: ConditionExpression | undefined): number {
  if (!expr) {
    return 0;
  }
  if (expr.kind === 'comparison') {
    return 2;
  }
  if (expr.kind === 'not') {
    return 1 + conditionComplexity(expr.operand);
  }
  return 1 + expr.operands.reduce((total, operand) => total + conditionComplexity(operand), 0);
}

function requirementSpecificity(requirement: Requirement): number {
  if (requirement.kind === 'audit') {
    return requirement.level === 'full' ? 3 : requirement.level === 'standard' ? 2 : 1;
  }
  if (requirement.kind === 'max_risk') {
    return 2;
  }
  const spec = parseApprovalRequirementSpec(requirement.mode);
  if (spec.kind === 'dual') {
    return 6 + spec.roles.length;
  }
  if (spec.kind === 'multi') {
    return 5 + spec.roles.length;
  }
  return 4 + spec.roles.length;
}

function buildDecisionId(manifest: NormalizedManifest, input: RuntimeInput): string {
  const source = JSON.stringify({
    policyName: manifest.policyName,
    version: manifest.version,
    action: input.action,
    resource: input.resource,
    actor: input.actor,
    data: input.data,
    context: input.context
  });
  let hash = 0;
  for (let index = 0; index < source.length; index += 1) {
    hash = (hash * 31 + source.charCodeAt(index)) >>> 0;
  }
  return `${manifest.policyName}-${manifest.version}-${hash.toString(16)}`;
}

function buildExplanation(
  manifest: NormalizedManifest,
  finalEffect: 'allow' | 'deny',
  usedDefault: boolean,
  traces: RuleTrace[],
  approvalStatus: string,
  precedence: { winningRules: string[]; winningScore: number }
): string {
  if (usedDefault) {
    return `No rule matched; default effect '${manifest.defaultEffect}' determined the final decision.`;
  }
  const matched = traces.filter((item) => item.matched);
  const summary = matched.map((item) => `${item.ruleName}:${item.effect}@${item.specificityScore}`).join(', ');
  const approvalSuffix = approvalStatus === 'not_applicable' ? '' : ` Approval status: ${approvalStatus}.`;
  return `Decision resolved to '${finalEffect}' using '${manifest.precedenceModel?.strategy ?? 'default_effect'}'. Winning score: ${precedence.winningScore}. Winning rules: ${precedence.winningRules.join(', ') || 'none'}. Matched rules: ${summary}.${approvalSuffix}`;
}

function targetMatches(rule: NormalizedRule, input: RuntimeInput): boolean {
  return rule.target.actions.includes(input.action) && rule.target.resources.includes(input.resource);
}

function evaluateRequirements(
  requirements: Requirement[],
  input: RuntimeInput,
  options: EvaluationOptions,
  useUnsafeSimulation: boolean,
  validationReasons: Set<string>,
  verifiedApprovalRoles: Set<string>
): RuleTrace['requirementChecks'] {
  const subjectActorId = resolveSubjectActorId(input);
  const payloadSha256 = computeApprovalPayloadSha256(
    options.approvalPayload !== undefined ? options.approvalPayload : (input.data ?? {})
  );

  return requirements.map((requirement) => {
    if (requirement.kind === 'approval') {
      const spec = parseApprovalRequirementSpec(requirement.mode);
      const expectedKey = requirement.mode;
      const requiredRoles = spec.roles.length > 0 ? spec.roles : [requirement.mode];

      if (useUnsafeSimulation) {
        const provided = input.approvals ?? {};
        const directPass = Boolean(provided[expectedKey]);
        const rolePass = spec.roles.length > 0 && spec.roles.every((role) => Boolean(provided[role]));
        const passed = directPass || rolePass;
        const actualRoles = Object.entries(provided).filter(([, value]) => value).map(([key]) => key).sort();
        return {
          kind: 'approval',
          passed,
          expected: expectedKey,
          actual: actualRoles.join(', ') || 'missing',
          details: `${spec.label}; required roles: ${spec.roles.join(', ')} (unsafe_simulation_only)`
        };
      }

      const verification = verifyApprovalTokens(input.approvalTokens, {
        secret: options.approvalSecret ?? '',
        requiredApprovals: requiredRoles,
        subjectActorId,
        action: input.action,
        resource: input.resource,
        payloadSha256,
        nowEpochSeconds: options.nowEpochSeconds
      });
      for (const role of verification.verifiedRoles) {
        verifiedApprovalRoles.add(role);
      }
      if (!verification.valid) {
        validationReasons.add(verification.reason);
      }
      return {
        kind: 'approval',
        passed: verification.valid,
        expected: expectedKey,
        actual: verification.valid ? verification.verifiedRoles.join(', ') : verification.reason,
        details: `${spec.label}; required roles: ${requiredRoles.join(', ')}`
      };
    }

    if (requirement.kind === 'audit') {
      const providedLevel = input.audit?.level ?? 'none';
      const cmp = compareOrderedEnumStrict(providedLevel, requirement.level, 'audit_level');
      if (!cmp.valid) {
        validationReasons.add(cmp.reason);
        return {
          kind: 'audit',
          passed: false,
          expected: requirement.level,
          actual: typeof providedLevel === 'string' ? providedLevel : 'invalid',
          details: cmp.reason
        };
      }
      return {
        kind: 'audit',
        passed: cmp.comparison >= 0,
        expected: requirement.level,
        actual: String(providedLevel)
      };
    }

    const rawRisk = resolvePath(input as unknown as Record<string, unknown>, ['context', 'risk_level']);
    const cmp = compareOrderedEnumStrict(rawRisk, requirement.level, 'risk_level');
    if (!cmp.valid) {
      validationReasons.add(cmp.reason);
      return {
        kind: 'max_risk',
        passed: false,
        expected: requirement.level,
        actual: rawRisk === undefined ? 'missing' : String(rawRisk),
        details: cmp.reason
      };
    }
    return {
      kind: 'max_risk',
      passed: cmp.comparison <= 0,
      expected: requirement.level,
      actual: String(rawRisk)
    };
  });
}

function resolveSubjectActorId(input: RuntimeInput): string {
  const candidate = input.actor?.id ?? input.actor?.agent ?? input.actor?.sub;
  return typeof candidate === 'string' ? candidate : '';
}

function evaluateCondition(expr: ConditionExpression, input: RuntimeInput, validationReasons: Set<string>): boolean {
  if (expr.kind === 'all') {
    return expr.operands.every((operand) => evaluateCondition(operand, input, validationReasons));
  }
  if (expr.kind === 'any') {
    return expr.operands.some((operand) => evaluateCondition(operand, input, validationReasons));
  }
  if (expr.kind === 'not') {
    return !evaluateCondition(expr.operand, input, validationReasons);
  }

  const left = resolveValue(expr.left, input);
  const right = resolveValue(expr.right, input);

  switch (expr.operator) {
    case 'eq':
      return left === right;
    case 'neq':
      return left !== right;
    case 'contains':
      return Array.isArray(left) ? left.includes(right) : typeof left === 'string' && typeof right === 'string' ? left.includes(right) : false;
    case 'in':
      return Array.isArray(right) ? right.includes(left) : false;
    case 'lt':
    case 'lte':
    case 'gt':
    case 'gte': {
      const cmp = compareComparableStrict(left, right, expr.left);
      if (cmp === null) {
        return false;
      }
      if (typeof cmp === 'string') {
        validationReasons.add(cmp);
        return false;
      }
      if (expr.operator === 'lt') return cmp < 0;
      if (expr.operator === 'lte') return cmp <= 0;
      if (expr.operator === 'gt') return cmp > 0;
      return cmp >= 0;
    }
    default:
      return false;
  }
}

function compareComparableStrict(left: unknown, right: unknown, reference: ValueExpression): number | string | null {
  if (typeof left === 'number' && typeof right === 'number' && Number.isFinite(left) && Number.isFinite(right)) {
    return left - right;
  }
  if (reference.kind === 'reference') {
    const path = reference.path.join('.');
    if (path === 'context.risk_level') {
      const result = compareOrderedEnumStrict(left, right, 'risk_level');
      return result.valid ? result.comparison : result.reason;
    }
    if (path === 'data.classification') {
      const result = compareOrderedEnumStrict(left, right, 'data_classification');
      return result.valid ? result.comparison : result.reason;
    }
    if (path === 'audit.level') {
      const result = compareOrderedEnumStrict(left, right, 'audit_level');
      return result.valid ? result.comparison : result.reason;
    }
  }
  if (typeof left !== 'string' || typeof right !== 'string') {
    return null;
  }
  return left.localeCompare(right);
}

function resolveValue(expr: ValueExpression, input: RuntimeInput): unknown {
  if (expr.kind === 'reference') {
    return resolvePath(input as unknown as Record<string, unknown>, expr.path);
  }
  if (expr.kind === 'array') {
    return expr.items.map((item) => resolveValue(item, input));
  }
  return expr.value;
}

function resolvePath(root: Record<string, unknown>, path: string[]): unknown {
  let current: unknown = root;
  for (const segment of path) {
    if (!current || typeof current !== 'object' || !(segment in (current as Record<string, unknown>))) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}
