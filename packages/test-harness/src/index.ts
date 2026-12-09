import { ComplianceReport, NormalizedManifest, RiskLevel } from '../../aipl-ast/src';
import { DecisionTrace, evaluateManifestDetailed, RuntimeInput } from '../../runtime-js/src';

export interface PolicyTestAssertion {
  final_effect?: 'allow' | 'deny';
  required_approval?: string;
  denied_reason_contains?: string;
  evidence_required?: boolean;
  risk_level?: RiskLevel;
  compliance_gap?: string;
  ledger_event_type?: string;
}

export interface PolicyTestCase {
  name: string;
  description?: string;
  input: RuntimeInput;
  expect: PolicyTestAssertion;
}

export interface PolicyTestSuite {
  schemaVersion: 'aipc.policy-test-suite.v1' | string;
  name: string;
  policyName?: string;
  coverageThreshold?: number;
  tests: PolicyTestCase[];
}

export interface PolicyTestResult {
  name: string;
  status: 'passed' | 'failed';
  assertions: Array<{
    assertion: keyof PolicyTestAssertion;
    expected: unknown;
    actual: unknown;
    passed: boolean;
    message: string;
  }>;
  decisionTrace: DecisionTrace;
}

export interface PolicyCoverageReport {
  schemaVersion: 'aipc.policy-coverage.v1';
  ruleCoverage: number;
  riskyPathCoverage: number;
  denyCoverage: number;
  approvalCoverage: number;
  evidenceCoverage: number;
  coveredRuleIds: string[];
  uncoveredRuleIds: string[];
  riskyRuleIds: string[];
  thresholds: {
    requested: number;
    passed: boolean;
  };
}

export interface PolicyTestRunReport {
  schemaVersion: 'aipc.policy-test-run.v1';
  suiteName: string;
  policyName: string;
  policyVersion: string;
  generatedAt: string;
  status: 'passed' | 'failed';
  summary: {
    total: number;
    passed: number;
    failed: number;
  };
  results: PolicyTestResult[];
  coverage: PolicyCoverageReport;
  goldenTraces: Array<{
    testName: string;
    decisionId: string;
    finalEffect: 'allow' | 'deny';
    winningRules: string[];
    explanation: string;
  }>;
  ciGate: {
    exitCode: 0 | 2 | 3;
    message: string;
  };
}

export function parsePolicyTestSuite(source: string): PolicyTestSuite {
  const parsed = JSON.parse(source) as PolicyTestSuite;
  if (!parsed.name || !Array.isArray(parsed.tests)) {
    throw new Error('Invalid policy test suite: expected name and tests array.');
  }
  return parsed;
}

export function runPolicyTestSuite(manifest: NormalizedManifest, complianceReport: ComplianceReport, suite: PolicyTestSuite): PolicyTestRunReport {
  const results = suite.tests.map((testCase) => runPolicyTestCase(manifest, complianceReport, testCase));
  const coverage = buildPolicyCoverageReport(manifest, results, suite.coverageThreshold ?? 70);
  const failed = results.filter((result) => result.status === 'failed').length;
  const gateFailed = failed > 0 || !coverage.thresholds.passed;
  return {
    schemaVersion: 'aipc.policy-test-run.v1',
    suiteName: suite.name,
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    generatedAt: new Date().toISOString(),
    status: gateFailed ? 'failed' : 'passed',
    summary: {
      total: results.length,
      passed: results.length - failed,
      failed
    },
    results,
    coverage,
    goldenTraces: results.map((result) => ({
      testName: result.name,
      decisionId: result.decisionTrace.decisionId,
      finalEffect: result.decisionTrace.finalEffect,
      winningRules: result.decisionTrace.winningRules,
      explanation: result.decisionTrace.explanation
    })),
    ciGate: {
      exitCode: gateFailed ? (failed > 0 ? 3 : 2) : 0,
      message: gateFailed
        ? failed > 0
          ? `${failed} policy test(s) failed.`
          : `Coverage gate failed: ${coverage.ruleCoverage}% below ${coverage.thresholds.requested}%.`
        : 'Policy test suite passed.'
    }
  };
}

export function renderPolicyTestMarkdown(report: PolicyTestRunReport): string {
  const lines = [
    `# Policy Test Report — ${report.suiteName}`,
    '',
    `- Policy: ${report.policyName}@${report.policyVersion}`,
    `- Status: ${report.status}`,
    `- Tests: ${report.summary.passed}/${report.summary.total} passed`,
    `- Rule coverage: ${report.coverage.ruleCoverage}%`,
    `- Risky path coverage: ${report.coverage.riskyPathCoverage}%`,
    `- Deny coverage: ${report.coverage.denyCoverage}%`,
    `- Approval coverage: ${report.coverage.approvalCoverage}%`,
    `- Evidence coverage: ${report.coverage.evidenceCoverage}%`,
    '',
    '## Results',
    ''
  ];
  for (const result of report.results) {
    lines.push(`### ${result.status === 'passed' ? '✅' : '❌'} ${result.name}`);
    lines.push(`- Final effect: ${result.decisionTrace.finalEffect}`);
    lines.push(`- Winning rules: ${result.decisionTrace.winningRules.join(', ') || 'default'}`);
    for (const assertion of result.assertions) {
      lines.push(`- ${assertion.passed ? 'PASS' : 'FAIL'} ${String(assertion.assertion)} — ${assertion.message}`);
    }
    lines.push('');
  }
  lines.push('## CI gate', '', report.ciGate.message, '');
  return lines.join('\n');
}

function runPolicyTestCase(manifest: NormalizedManifest, complianceReport: ComplianceReport, testCase: PolicyTestCase): PolicyTestResult {
  const decisionTrace = evaluateManifestDetailed(manifest, testCase.input, { enforcementStage: manifest.lifecycle?.currentStage });
  const assertions = evaluateAssertions(complianceReport, testCase.expect, decisionTrace, testCase.input);
  return {
    name: testCase.name,
    status: assertions.every((assertion) => assertion.passed) ? 'passed' : 'failed',
    assertions,
    decisionTrace
  };
}

function evaluateAssertions(complianceReport: ComplianceReport, expect: PolicyTestAssertion, trace: DecisionTrace, input: RuntimeInput): PolicyTestResult['assertions'] {
  const assertions: PolicyTestResult['assertions'] = [];
  if (expect.final_effect) {
    assertions.push(assertion('final_effect', expect.final_effect, trace.finalEffect, trace.finalEffect === expect.final_effect, `expected ${expect.final_effect}, got ${trace.finalEffect}`));
  }
  if (expect.required_approval) {
    const required = trace.approvalSummary.requiredByMatchedRules.includes(expect.required_approval);
    assertions.push(assertion('required_approval', expect.required_approval, trace.approvalSummary.requiredByMatchedRules, required, required ? 'required approval was detected' : 'required approval was not detected'));
  }
  if (expect.denied_reason_contains) {
    const contains = trace.explanation.toLowerCase().includes(expect.denied_reason_contains.toLowerCase()) || trace.traces.some((item) => (item.reason ?? '').toLowerCase().includes(expect.denied_reason_contains!.toLowerCase()));
    assertions.push(assertion('denied_reason_contains', expect.denied_reason_contains, trace.explanation, contains, contains ? 'denial reason matched' : 'denial reason did not match'));
  }
  if (typeof expect.evidence_required === 'boolean') {
    const actual = trace.traces.some((item) => item.requirementChecks.some((check) => check.kind === 'audit')) || complianceReport.controls.some((control) => (control.evidenceRequirements ?? []).length > 0);
    assertions.push(assertion('evidence_required', expect.evidence_required, actual, actual === expect.evidence_required, `expected evidence_required ${expect.evidence_required}, got ${actual}`));
  }
  if (expect.risk_level) {
    const actual = String(input.context?.risk_level ?? input.context?.riskLevel ?? 'unknown');
    assertions.push(assertion('risk_level', expect.risk_level, actual, actual === expect.risk_level, `expected risk level ${expect.risk_level}, got ${actual}`));
  }
  if (expect.compliance_gap) {
    const actual = complianceReport.gapDetails.some((gap) => `${gap.framework}:${gap.controlId}:${gap.gap}`.toLowerCase().includes(expect.compliance_gap!.toLowerCase()));
    assertions.push(assertion('compliance_gap', expect.compliance_gap, actual, actual, actual ? 'expected compliance gap found' : 'expected compliance gap not found'));
  }
  if (expect.ledger_event_type) {
    const actual = trace.finalEffect === 'allow' ? 'decision_allowed' : 'decision_denied';
    assertions.push(assertion('ledger_event_type', expect.ledger_event_type, actual, actual === expect.ledger_event_type, `expected ledger event ${expect.ledger_event_type}, got ${actual}`));
  }
  return assertions;
}

function assertion(assertionName: keyof PolicyTestAssertion, expected: unknown, actual: unknown, passed: boolean, message: string): PolicyTestResult['assertions'][number] {
  return { assertion: assertionName, expected, actual, passed, message };
}

function buildPolicyCoverageReport(manifest: NormalizedManifest, results: PolicyTestResult[], threshold: number): PolicyCoverageReport {
  const allRuleIds = manifest.rules.map((rule) => rule.id);
  const traces = results.flatMap((result) => result.decisionTrace.traces);
  const coveredRuleIds = [...new Set(traces.filter((trace) => trace.targetMatched || trace.matched).map((trace) => trace.ruleId))].sort();
  const uncoveredRuleIds = allRuleIds.filter((ruleId) => !coveredRuleIds.includes(ruleId));
  const riskyRules = manifest.rules.filter(isRiskyRule).map((rule) => rule.id);
  const riskyCovered = riskyRules.filter((ruleId) => coveredRuleIds.includes(ruleId));
  const denyRules = manifest.rules.filter((rule) => rule.effect === 'deny').map((rule) => rule.id);
  const denyCovered = denyRules.filter((ruleId) => traces.some((trace) => trace.ruleId === ruleId && trace.targetMatched));
  const approvalRules = manifest.rules.filter((rule) => rule.require.some((req) => req.kind === 'approval')).map((rule) => rule.id);
  const approvalCovered = approvalRules.filter((ruleId) => traces.some((trace) => trace.ruleId === ruleId && trace.requirementChecks.some((check) => check.kind === 'approval')));
  const evidenceRules = manifest.rules.filter((rule) => rule.require.some((req) => req.kind === 'audit')).map((rule) => rule.id);
  const evidenceCovered = evidenceRules.filter((ruleId) => traces.some((trace) => trace.ruleId === ruleId && trace.requirementChecks.some((check) => check.kind === 'audit')));
  const ruleCoverage = pct(coveredRuleIds.length, allRuleIds.length);
  return {
    schemaVersion: 'aipc.policy-coverage.v1',
    ruleCoverage,
    riskyPathCoverage: pct(riskyCovered.length, riskyRules.length),
    denyCoverage: pct(denyCovered.length, denyRules.length),
    approvalCoverage: pct(approvalCovered.length, approvalRules.length),
    evidenceCoverage: pct(evidenceCovered.length, evidenceRules.length),
    coveredRuleIds,
    uncoveredRuleIds,
    riskyRuleIds: riskyRules,
    thresholds: {
      requested: threshold,
      passed: ruleCoverage >= threshold
    }
  };
}

function isRiskyRule(rule: { target: { actions: string[] }; require: Array<{ kind: string }> }): boolean {
  return rule.target.actions.some((action) => /external|send|execute|payment|release|export|admin|identity|delete|code/i.test(action)) || rule.require.some((req) => req.kind === 'approval' || req.kind === 'max_risk');
}

function pct(value: number, total: number): number {
  if (total === 0) return 100;
  return Math.round((value / total) * 100);
}
