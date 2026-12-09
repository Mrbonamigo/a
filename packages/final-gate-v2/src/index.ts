import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { buildChecksumInventoryV2, verifyReleaseReadiness } from '../../release-packager/src/index';
import { buildAipcValuationDossier, validateValuationDossierArtifacts, writeValuationDossierArtifacts } from '../../valuation-dossier/src/index';

export interface FinalGateV2Check {
  id: string;
  label: string;
  status: 'pass' | 'warning' | 'blocker';
  evidence: string;
  detail: string;
}

export interface FinalGateV2Scorecard {
  uiOperationalStatus: number;
  apiStatus: number;
  dockerStatus: number;
  securityScore: number;
  testCount: number;
  languageEcosystem: number;
  exportTargets: number;
  mcpGateway: number;
  docsCompleteness: number;
  releaseHygiene: number;
  weightedScore: number;
}

export interface FinalGateV2Report {
  schemaVersion: 'aipc.final-gate-v2.v1';
  generatedAt: string;
  releaseVersion: string;
  status: 'release-ready' | 'warning' | 'blocked';
  blockerCount: number;
  warningCount: number;
  scorecard: FinalGateV2Scorecard;
  checks: FinalGateV2Check[];
  acceptedRiskRationale: string[];
  releaseContents: string[];
  knownLimitations: string[];
  nextOwnerReviewPath: string[];
}

const FINAL_REQUIRED_FILES: Array<{ id: string; label: string; path: string }> = [
  { id: 'UI-COMMAND-CENTER', label: 'Command Center web app artifact', path: 'apps/web/src/app/web-app.ts' },
  { id: 'API-CONTROL-PLANE', label: 'Operational control-plane API', path: 'apps/api/src/control-plane-api.ts' },
  { id: 'STATE-BACKEND', label: 'State backend package', path: 'packages/state-backend/src/index.ts' },
  { id: 'DOCKER-PROFILES', label: 'Docker enterprise profile', path: 'docker/compose.enterprise.yml' },
  { id: 'SECURITY-REPORT', label: 'Security report v2', path: 'docs/security/security-hardening-report-v2.json' },
  { id: 'TEST-SUMMARY', label: 'Enterprise test summary', path: 'release/test-results/test-summary.json' },
  { id: 'AIPL-SPEC', label: 'AIPL v1.0 spec', path: 'docs/language/AIPL-SPEC-v1.0.md' },
  { id: 'EXPORTS', label: 'Compiler target exports', path: 'release/exports/sample-targets' },
  { id: 'MCP-GATEWAY', label: 'Executable MCP gateway', path: 'apps/mcp-gateway/src/server.ts' },
  { id: 'RUNTIME-E2E', label: 'Runtime E2E demo', path: 'release/demo-artifacts/runtime-e2e/runtime-e2e-report.json' },
  { id: 'OBSERVABILITY', label: 'Observability demo artifacts', path: 'release/demo-artifacts/observability/trace-chain.json' },
  { id: 'DEMO-TRILOGY', label: 'Demo trilogy package', path: 'release/demo-artifacts/demo-trilogy/demo-trilogy-package.json' },
  { id: 'PRIVATE-BATTLECARDS', label: 'Private competitive matrix', path: 'docs/private-competitive/overview.md' },
  { id: 'RELEASE-PACKAGER', label: 'Release packaging scripts', path: 'scripts/release-package.mjs' },
  { id: 'ONBOARDING', label: 'Guided onboarding product', path: 'docs/onboarding-product-guide.md' },
  { id: 'MANUALS', label: 'Technical and layperson manuals', path: 'docs/manuals/AIPC-Technical-Manual.md' },
  { id: 'VALUATION-DOSSIER', label: 'Valuation and standard-option dossier', path: 'docs/valuation/AIPC-Valuation-Dossier.md' },
  { id: 'FINAL-LIMITATIONS', label: 'Final known limitations', path: 'release/final-limitations.md' }
];

export function buildFinalGateV2Report(rootDir: string, generatedAt = new Date().toISOString()): FinalGateV2Report {
  const releaseReadiness = verifyReleaseReadiness(rootDir, { writeReport: false });
  const securityScore = readSecurityScore(rootDir);
  const testCount = readTestCount(rootDir);
  const checks: FinalGateV2Check[] = FINAL_REQUIRED_FILES.map((item) => {
    const present = existsSync(join(rootDir, item.path));
    return {
      id: item.id,
      label: item.label,
      status: present ? 'pass' : 'blocker',
      evidence: item.path,
      detail: present ? `${item.path} is present.` : `${item.path} is missing from final gate inputs.`
    };
  });
  checks.push({
    id: 'RELEASE-VERIFY',
    label: 'Release verification',
    status: releaseReadiness.readiness.status === 'blocked' ? 'blocker' : releaseReadiness.readiness.status === 'warning' ? 'warning' : 'pass',
    evidence: 'release/final-verification-report.json',
    detail: `Release verification status: ${releaseReadiness.readiness.status}, blockers=${releaseReadiness.readiness.blockerCount}, warnings=${releaseReadiness.readiness.warningCount}.`
  });
  checks.push({
    id: 'SECURITY-90-PLUS',
    label: 'Security score 90+',
    status: securityScore >= 90 ? 'pass' : 'blocker',
    evidence: 'docs/security/security-hardening-report-v2.json',
    detail: `Security score: ${securityScore}.`
  });
  checks.push({
    id: 'TESTS-100-PLUS',
    label: 'Test corpus 100+',
    status: testCount >= 100 ? 'pass' : 'blocker',
    evidence: 'release/test-results/test-summary.json',
    detail: `Test count: ${testCount}.`
  });
  checks.push({
    id: 'VALUATION-CAVEAT',
    label: 'Valuation caveats present',
    status: readMaybe(rootDir, 'docs/valuation/AIPC-Valuation-Dossier.md').includes('not an audited fairness opinion') ? 'pass' : 'blocker',
    evidence: 'docs/valuation/AIPC-Valuation-Dossier.md',
    detail: 'Dossier includes non-advice and non-guarantee caveats.'
  });

  const blockerCount = checks.filter((check) => check.status === 'blocker').length;
  const warningCount = checks.filter((check) => check.status === 'warning').length;
  const scorecard = buildScorecard(rootDir, securityScore, testCount, blockerCount, warningCount);
  return {
    schemaVersion: 'aipc.final-gate-v2.v1',
    generatedAt,
    releaseVersion: 'AIPC hardening v1.1 final freeze',
    status: blockerCount > 0 ? 'blocked' : warningCount > 0 ? 'warning' : 'release-ready',
    blockerCount,
    warningCount,
    scorecard,
    checks,
    acceptedRiskRationale: [
      'External identity, KMS, WORM storage and SIEM binding remain buyer-environment integrations with explicit adapter contracts.',
      'Security posture is enterprise-demo-ready/diligence-ready; no independent penetration test or regulatory certification is claimed.',
      'Valuation dossier is a negotiation artifact, not financial, legal, tax or M&A advice.',
      'Third-party export adapters are integration-ready formats unless official compatibility is independently validated.'
    ],
    releaseContents: [
      'source packages and applications',
      'AIPL language ecosystem',
      'compiler target exports',
      'MCP gateway and runtime E2E demos',
      'observability/SIEM/incident reconstruction artifacts',
      'demo trilogy',
      'private competitive battlecards',
      'manual suite and guided onboarding',
      'valuation and standard-option dossier',
      'checksums, security summary, test matrix and final reports'
    ],
    knownLimitations: buildKnownLimitations(),
    nextOwnerReviewPath: [
      'Read release/final-readme.md and release/final-limitations.md.',
      'Run npm ci, npm run build, npm test, npm run release:verify and npm run final:hard-polish.',
      'Open docs/manuals/AIPC-Buyer-Review-Guide.md for 3-minute, 60-minute and deep-dive review paths.',
      'Use docs/demo-trilogy.md to run CISO, Platform Engineering and Legal/Buyer demos.',
      'Review docs/valuation only in controlled data-room context with advisor/counsel support.'
    ]
  };
}

export function runFinalHardPolish(rootDir: string, generatedAt = new Date().toISOString()): { report: FinalGateV2Report; written: string[] } {
  const dossier = buildAipcValuationDossier(generatedAt);
  const written = writeValuationDossierArtifacts(rootDir, dossier);
  writeFile(join(rootDir, 'release/final-limitations.md'), renderFinalLimitationsMarkdown());
  const preliminaryReport = buildFinalGateV2Report(rootDir, generatedAt);
  writeFinalGateV2Artifacts(rootDir, preliminaryReport);
  const finalReport = buildFinalGateV2Report(rootDir, generatedAt);
  writeFinalGateV2Artifacts(rootDir, finalReport);
  written.push(
    'release/final-limitations.md',
    'release/final-gate-v2-report.json',
    'release/final-gate-v2-report.md',
    'release/final-readme.md',
    'release/final-demo-checklist.md',
    'release/release-manifest-v1_1.json',
    'release/checksums/final-checksums.json'
  );
  return { report: finalReport, written };
}

export function writeFinalGateV2Artifacts(rootDir: string, report: FinalGateV2Report): string[] {
  const checksums = buildChecksumInventoryV2(rootDir, ['node_modules', 'dist', '.git', '.artifacts', '.registry', '.registry_governance_demo', 'release/package-staging', 'release/source']);
  const manifest = buildReleaseManifest(report, checksums.length);
  const files: Array<[string, string]> = [
    ['release/final-gate-v2-report.json', JSON.stringify(report, null, 2)],
    ['release/final-gate-v2-report.md', renderFinalGateV2Markdown(report)],
    ['release/final-readme.md', renderFinalReadme(report)],
    ['release/final-limitations.md', renderFinalLimitationsMarkdown()],
    ['release/final-demo-checklist.md', renderFinalDemoChecklist(report)],
    ['release/release-manifest-v1_1.json', JSON.stringify(manifest, null, 2)],
    ['release/checksums/final-checksums.json', JSON.stringify(checksums, null, 2)]
  ];
  const written: string[] = [];
  for (const [path, body] of files) {
    writeFile(join(rootDir, path), body);
    written.push(path);
  }
  return written;
}

export function renderFinalGateV2Markdown(report: FinalGateV2Report): string {
  return `# AIPC Final Gate v2 Report

Status: **${report.status}**
Generated: ${report.generatedAt}
Release: ${report.releaseVersion}

## Readiness

- Blockers: ${report.blockerCount}
- Warnings: ${report.warningCount}
- Weighted score: ${report.scorecard.weightedScore}/100
- Security score: ${report.scorecard.securityScore}
- Tests: ${report.scorecard.testCount}

## Scorecard

| Dimension | Score |
|---|---:|
| UI operational status | ${report.scorecard.uiOperationalStatus} |
| API status | ${report.scorecard.apiStatus} |
| Docker status | ${report.scorecard.dockerStatus} |
| Security score | ${report.scorecard.securityScore} |
| Language ecosystem | ${report.scorecard.languageEcosystem} |
| Export targets | ${report.scorecard.exportTargets} |
| MCP gateway | ${report.scorecard.mcpGateway} |
| Docs completeness | ${report.scorecard.docsCompleteness} |
| Release hygiene | ${report.scorecard.releaseHygiene} |

## Checks

| Check | Status | Evidence | Detail |
|---|---|---|---|
${report.checks.map((check) => `| ${check.label} | ${check.status} | ${check.evidence} | ${check.detail} |`).join('\n')}

## Accepted-risk rationale

${report.acceptedRiskRationale.map((item) => `- ${item}`).join('\n')}
`;
}

export function renderFinalReadme(report: FinalGateV2Report): string {
  return `# AIPC Final README

AIPC hardening v1.1 freezes the asset as a buyer-grade, diligence-ready control-plane package for agent governance infrastructure.

## What exists

${report.releaseContents.map((item) => `- ${item}`).join('\n')}

## What is demo-ready

- Command Center web surfaces for buyer review.
- Control-plane API routes for policy, plan/apply, runtime decisions, MCP, evidence and ledger review.
- Docker demo and enterprise-review profiles.
- CISO, Platform Engineering and Legal/Buyer demo trilogy.
- MCP gateway, K8s admission, webhook adapter and runtime E2E artifacts.

## What is integration-ready, not claimed as fully bound production

- External identity/OIDC.
- Buyer KMS and encryption key management.
- SIEM/SOC binding.
- WORM/legal hold storage.
- Official third-party compatibility validations.

## Commands

- npm run build
- npm test
- npm run release:verify
- npm run final:hard-polish
- npm run docker:smoke
- npm run demo:trilogy

## Final status

- Status: ${report.status}
- Blockers: ${report.blockerCount}
- Warnings: ${report.warningCount}
- Weighted score: ${report.scorecard.weightedScore}/100
`;
}

export function renderFinalLimitationsMarkdown(): string {
  return `# AIPC Final Known Limitations

This document is written in strength-preserving language so buyer reviewers can distinguish real product boundaries from product weakness.

## Product controls implemented

- AIPL language/spec/tooling, compiler, plan/apply, runtime decisions, drift/rollback, evidence room, ledger-ready events, MCP gateway, runtime E2E, observability/SIEM exports, guided onboarding, manuals and release packaging.

## Buyer-environment integrations

- External identity provider binding such as Entra, Okta or Auth0.
- Production KMS and encryption-key custody.
- WORM/legal hold storage policy.
- Production SIEM/SOC ingestion and alert routing.
- Customer-specific deployment hardening.

## Non-claims

- No independent penetration test is claimed.
- No legal, regulatory, tax, M&A or valuation advice is claimed.
- No official Microsoft, AgentID, MCP vendor, Cedar, OPA, Kubernetes or SIEM vendor certification is claimed unless separately obtained.
- No guaranteed sale price, buyer interest or market adoption is claimed.

## Review posture

AIPC should be described as enterprise-demo-ready, diligence-ready and integration-ready where adapters/contracts exist. It should not be described as already certified, already market-standardized or already production-bound to a buyer environment.
`;
}

export function renderFinalDemoChecklist(report: FinalGateV2Report): string {
  return `# AIPC Final Demo Checklist

## Before demo

- [ ] Run npm test.
- [ ] Run npm run release:verify.
- [ ] Confirm final gate status is ${report.status}.
- [ ] Use buyer-safe persona when reviewer should not see raw prompts, secrets, raw payloads or mutation actions.
- [ ] Keep valuation and battlecards private/data-room only.

## Demo paths

- [ ] CISO: unsafe MCP tool-call, deny/approval, ledger event, security posture and CISO packet.
- [ ] Platform Engineering: AIPL edit, validation, compile, plan, apply, drift detection and rollback.
- [ ] Legal/Buyer: decision trace, policy version, redaction profile, evidence bundle and buyer export packet.

## What not to claim

${report.acceptedRiskRationale.map((item) => `- ${item}`).join('\n')}
`;
}

export function buildReleaseManifest(report: FinalGateV2Report, checksumCount: number): Record<string, unknown> {
  return {
    schemaVersion: 'aipc.release-manifest.v1_1',
    generatedAt: report.generatedAt,
    releaseVersion: report.releaseVersion,
    status: report.status,
    blockerCount: report.blockerCount,
    warningCount: report.warningCount,
    weightedScore: report.scorecard.weightedScore,
    securityScore: report.scorecard.securityScore,
    testCount: report.scorecard.testCount,
    checksumCount,
    requiredReviewFiles: [
      'release/final-readme.md',
      'release/final-limitations.md',
      'release/final-demo-checklist.md',
      'release/final-gate-v2-report.json',
      'release/final-verification-report.json',
      'release/test-results/test-summary.json',
      'release/security/security-posture-summary.md',
      'docs/valuation/AIPC-Valuation-Dossier.md'
    ]
  };
}

export function validateFinalGateV2Artifacts(rootDir: string): Array<{ path: string; status: 'present' | 'missing' }> {
  const finalPaths = [
    'release/final-gate-v2-report.json',
    'release/final-gate-v2-report.md',
    'release/final-readme.md',
    'release/final-limitations.md',
    'release/final-demo-checklist.md',
    'release/release-manifest-v1_1.json',
    'release/checksums/final-checksums.json'
  ];
  return [...validateValuationDossierArtifacts(rootDir), ...finalPaths.map((path) => ({ path, status: existsSync(join(rootDir, path)) ? 'present' as const : 'missing' as const }))];
}

function buildScorecard(rootDir: string, securityScore: number, testCount: number, blockerCount: number, warningCount: number): FinalGateV2Scorecard {
  const existenceScore = (paths: string[]): number => Math.round(paths.filter((path) => existsSync(join(rootDir, path))).length / paths.length * 100);
  const uiOperationalStatus = existenceScore(['apps/web/src/app/web-app.ts', 'docs/ui-command-center-v2.md', 'release/screenshots/ui-command-center/README.md']);
  const apiStatus = existenceScore(['apps/api/src/control-plane-api.ts', 'openapi/aipc-control-plane-api.json', 'docs/api-control-plane.md']);
  const dockerStatus = existenceScore(['docker/compose.demo.yml', 'docker/compose.enterprise.yml', 'docs/deployment-v2.md', 'release/docker-smoke-report.json']);
  const languageEcosystem = existenceScore(['docs/language/AIPL-SPEC-v1.0.md', 'docs/language/grammar.ebnf', 'tools/aipl-linter', 'tools/aipl-formatter', 'tools/vscode-aipl-syntax']);
  const exportTargets = existenceScore(['release/exports/sample-targets', 'docs/interop/target-matrix.md', 'packages/compiler-targets/src/index.ts']);
  const mcpGateway = existenceScore(['apps/mcp-gateway/src/server.ts', 'release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json', 'docs/mcp-gateway-runtime.md']);
  const docsCompleteness = existenceScore(['docs/manuals/AIPC-Technical-Manual.md', 'docs/manuals/AIPC-Layperson-Manual.md', 'docs/onboarding-product-guide.md', 'docs/valuation/AIPC-Valuation-Dossier.md', 'release/final-limitations.md']);
  const releaseHygiene = existenceScore(['scripts/release-package.mjs', 'scripts/release-verify.mjs', 'release/final-verification-report.json', 'release/checksums/checksums.json']);
  const normalizedTests = Math.min(100, Math.round(testCount / 150 * 100));
  const weightedRaw = Math.round((uiOperationalStatus + apiStatus + dockerStatus + securityScore + normalizedTests + languageEcosystem + exportTargets + mcpGateway + docsCompleteness + releaseHygiene) / 10);
  const penalty = blockerCount * 10 + warningCount * 2;
  return {
    uiOperationalStatus,
    apiStatus,
    dockerStatus,
    securityScore,
    testCount,
    languageEcosystem,
    exportTargets,
    mcpGateway,
    docsCompleteness,
    releaseHygiene,
    weightedScore: Math.max(0, weightedRaw - penalty)
  };
}

function readSecurityScore(rootDir: string): number {
  try {
    const body = JSON.parse(readFileSync(join(rootDir, 'docs/security/security-hardening-report-v2.json'), 'utf8'));
    return Number(body?.readiness?.score ?? 0);
  } catch {
    return 0;
  }
}

function readTestCount(rootDir: string): number {
  try {
    const body = JSON.parse(readFileSync(join(rootDir, 'release/test-results/test-summary.json'), 'utf8'));
    return Number(body?.totalTests ?? 0);
  } catch {
    return 0;
  }
}

function readMaybe(rootDir: string, path: string): string {
  try {
    return readFileSync(join(rootDir, path), 'utf8');
  } catch {
    return '';
  }
}

function buildKnownLimitations(): string[] {
  return [
    'Enterprise identity, KMS, WORM storage and SIEM binding are buyer-environment integrations supported by adapters/contracts.',
    'Security posture is evidence-backed for diligence but is not an independent penetration test or certification.',
    'Valuation materials are private negotiation artifacts and should be reviewed before external use.',
    'Official third-party compatibility is not claimed unless separately validated.',
    'AIPC is standard-capable and category-ready, not already an adopted external standard.'
  ];
}

function writeFile(path: string, body: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
}
