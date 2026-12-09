import { ConditionExpression, ComplianceReport, NormalizedManifest, NormalizedRule, Requirement } from '../../aipl-ast/src';
import { buildComplianceReport, diffComplianceReports } from '../../compliance-mapper/src';
import { extractSemanticDiffSignal, requirementSecurityWeight } from '../../policy-semantics/src';

export type DiffSeverity = 'info' | 'warning' | 'high';
export type RuleChangeKind =
  | 'rule-added'
  | 'rule-removed'
  | 'effect-changed'
  | 'target-expanded'
  | 'target-narrowed'
  | 'requirements-changed'
  | 'condition-changed'
  | 'reason-changed'
  | 'tags-changed'
  | 'compliance-coverage-changed';

export interface RuleChange {
  kind: RuleChangeKind;
  severity: DiffSeverity;
  ruleName: string;
  message: string;
}

export interface ManifestDiffSummary {
  fromPolicyVersion: string;
  toPolicyVersion: string;
  policyName: string;
  totalChanges: number;
  highSeverityChanges: number;
  complianceDelta: {
    fromTotalControls: number;
    toTotalControls: number;
    fromCoveredControls: number;
    toCoveredControls: number;
    fromNotCoveredControls: number;
    toNotCoveredControls: number;
    postureChanged: boolean;
    gainedControls: string[];
    lostControls: string[];
  };
  changes: RuleChange[];
}

export function diffManifests(left: NormalizedManifest, right: NormalizedManifest): ManifestDiffSummary {
  const changes: RuleChange[] = [];

  const leftRules = new Map(left.rules.map((rule) => [rule.name, rule]));
  const rightRules = new Map(right.rules.map((rule) => [rule.name, rule]));
  const ruleNames = [...new Set([...leftRules.keys(), ...rightRules.keys()])].sort();

  for (const ruleName of ruleNames) {
    const before = leftRules.get(ruleName);
    const after = rightRules.get(ruleName);

    if (!before && after) {
      changes.push({
        kind: 'rule-added',
        severity: inferAddedRuleSeverity(after),
        ruleName,
        message: `Rule '${ruleName}' was added with effect '${after.effect}'.`
      });
      continue;
    }

    if (before && !after) {
      changes.push({
        kind: 'rule-removed',
        severity: inferRemovedRuleSeverity(before),
        ruleName,
        message: `Rule '${ruleName}' was removed.`
      });
      continue;
    }

    if (!before || !after) {
      continue;
    }

    if (before.effect !== after.effect) {
      changes.push({
        kind: 'effect-changed',
        severity: 'high',
        ruleName,
        message: `Rule '${ruleName}' changed effect from '${before.effect}' to '${after.effect}'.`
      });
    }

    const targetDelta = compareTargets(before, after);
    if (targetDelta === 'expanded') {
      changes.push({
        kind: 'target-expanded',
        severity: after.effect === 'allow' ? 'high' : 'warning',
        ruleName,
        message: `Rule '${ruleName}' expanded its target scope.`
      });
    } else if (targetDelta === 'narrowed') {
      changes.push({
        kind: 'target-narrowed',
        severity: 'info',
        ruleName,
        message: `Rule '${ruleName}' narrowed its target scope.`
      });
    }

    if (JSON.stringify(before.require) !== JSON.stringify(after.require)) {
      changes.push({
        kind: 'requirements-changed',
        severity: compareRequirements(before.require, after.require),
        ruleName,
        message: `Rule '${ruleName}' changed enforcement requirements.`
      });
    }

    if (JSON.stringify(before.when ?? null) !== JSON.stringify(after.when ?? null)) {
      changes.push({
        kind: 'condition-changed',
        severity: compareConditions(before.when, after.when, after.effect),
        ruleName,
        message: `Rule '${ruleName}' changed conditional logic.`
      });
    }

    if ((before.reason ?? '') !== (after.reason ?? '')) {
      changes.push({
        kind: 'reason-changed',
        severity: 'info',
        ruleName,
        message: `Rule '${ruleName}' changed explanatory reason text.`
      });
    }

    if (JSON.stringify(before.tags) !== JSON.stringify(after.tags)) {
      changes.push({
        kind: 'tags-changed',
        severity: 'info',
        ruleName,
        message: `Rule '${ruleName}' changed tags.`
      });
    }
  }

  const leftCompliance = buildComplianceReport(left);
  const rightCompliance = buildComplianceReport(right);
  const complianceDelta = diffComplianceReports(leftCompliance, rightCompliance);
  const complianceChange = compareCompliance(leftCompliance, rightCompliance, complianceDelta);
  if (complianceChange) {
    changes.push(complianceChange);
  }

  return {
    fromPolicyVersion: left.version,
    toPolicyVersion: right.version,
    policyName: right.policyName,
    totalChanges: changes.length,
    highSeverityChanges: changes.filter((change) => change.severity === 'high').length,
    complianceDelta,
    changes
  };
}

function compareTargets(before: NormalizedRule, after: NormalizedRule): 'same' | 'expanded' | 'narrowed' {
  const beforeActions = new Set(before.target.actions);
  const afterActions = new Set(after.target.actions);
  const beforeResources = new Set(before.target.resources);
  const afterResources = new Set(after.target.resources);

  const actionsExpanded = isSuperset(afterActions, beforeActions) && !sameSet(beforeActions, afterActions);
  const resourcesExpanded = isSuperset(afterResources, beforeResources) && !sameSet(beforeResources, afterResources);
  const actionsNarrowed = isSubset(afterActions, beforeActions) && !sameSet(beforeActions, afterActions);
  const resourcesNarrowed = isSubset(afterResources, beforeResources) && !sameSet(beforeResources, afterResources);

  if (actionsExpanded || resourcesExpanded) return 'expanded';
  if (actionsNarrowed || resourcesNarrowed) return 'narrowed';
  return 'same';
}

function compareRequirements(before: Requirement[], after: Requirement[]): DiffSeverity {
  if (JSON.stringify(before) === JSON.stringify(after)) {
    return 'info';
  }

  const beforeWeight = requirementSecurityWeight(before);
  const afterWeight = requirementSecurityWeight(after);
  if (afterWeight < beforeWeight) {
    return 'high';
  }
  if (afterWeight > beforeWeight) {
    return 'info';
  }
  return 'warning';
}

function compareConditions(before: ConditionExpression | undefined, after: ConditionExpression | undefined, effect: 'allow' | 'deny'): DiffSeverity {
  if (!before && after) {
    return effect === 'allow' ? 'info' : 'warning';
  }
  if (before && !after) {
    return effect === 'allow' ? 'high' : 'info';
  }
  const signal = extractSemanticDiffSignal(before, after);
  if (effect === 'allow' && signal.severityLift >= 2) {
    return 'high';
  }
  if (effect === 'allow') {
    return 'warning';
  }
  return signal.severityLift >= 2 ? 'warning' : 'info';
}

function compareCompliance(before: ComplianceReport, after: ComplianceReport, delta: ManifestDiffSummary['complianceDelta']): RuleChange | undefined {
  if (
    before.summary.totalControls === after.summary.totalControls &&
    before.summary.coveredControls === after.summary.coveredControls &&
    before.summary.notCoveredControls === after.summary.notCoveredControls &&
    before.summary.overallPosture === after.summary.overallPosture
  ) {
    return undefined;
  }

  const severity: DiffSeverity =
    after.summary.notCoveredControls > before.summary.notCoveredControls || delta.lostControls.length > 0
      ? 'high'
      : delta.postureChanged && after.summary.overallPosture === 'strong'
        ? 'info'
        : 'warning';
  return {
    kind: 'compliance-coverage-changed',
    severity,
    ruleName: '__policy__',
    message: `Compliance posture changed from ${before.summary.overallPosture} (${before.summary.coveredControls} covered, ${before.summary.notCoveredControls} not covered) to ${after.summary.overallPosture} (${after.summary.coveredControls} covered, ${after.summary.notCoveredControls} not covered).`
  };
}

function inferAddedRuleSeverity(rule: NormalizedRule): DiffSeverity {
  if (rule.effect === 'allow' && (rule.target.actions.includes('execute_transfer') || rule.target.actions.includes('export_document'))) {
    return 'high';
  }
  return rule.effect === 'allow' ? 'warning' : 'info';
}

function inferRemovedRuleSeverity(rule: NormalizedRule): DiffSeverity {
  if (rule.effect === 'deny') {
    return 'high';
  }
  return 'warning';
}

function sameSet<T>(left: Set<T>, right: Set<T>): boolean {
  return left.size === right.size && [...left].every((item) => right.has(item));
}

function isSuperset<T>(left: Set<T>, right: Set<T>): boolean {
  return [...right].every((item) => left.has(item));
}

function isSubset<T>(left: Set<T>, right: Set<T>): boolean {
  return [...left].every((item) => right.has(item));
}
