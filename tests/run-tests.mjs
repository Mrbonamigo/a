import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { signApprovalToken } from '../dist/packages/security/src/index.js';
import { signApiBearerToken } from '../dist/apps/api/src/middleware/auth.js';
import { diffManifests } from '../dist/packages/semantic-diff/src/index.js';
import { evaluateManifest, evaluateManifestDetailed } from '../dist/packages/runtime-js/src/index.js';
import { buildComplianceReport } from '../dist/packages/compliance-mapper/src/index.js';
import { buildDiligenceReport, renderDiligenceMarkdown } from '../dist/packages/diligence-reporter/src/index.js';
import { readIndex, registerCompiledPolicy } from '../dist/packages/registry/src/index.js';
import { buildGovernanceReport, grantWaiver, updatePromotionMetadata } from '../dist/packages/governance-core/src/index.js';
import { parseApprovalRequirementSpec } from '../dist/packages/aipl-ast/src/index.js';
import { createPolicyEngine, createExpressStylePolicyMiddleware, loadPolicyArtifactFromRegistry } from '../dist/packages/integration-sdk/src/index.js';
import { closeIncident, openIncident, recordDecisionToLedger, verifyLedger, writeIncidentReconstruction, writeProofBundle } from '../dist/packages/accountability-ledger/src/index.js';
import { migratePolicySourceToV1 } from '../dist/packages/aipl-migrator/src/index.js';
import { validateSchemaContracts, buildAgenticDomainModel, buildJsonSchemaCatalog } from '../dist/packages/schema/src/index.js';
import { buildPermissionGraph, diffPermissionGraphs, renderGraphDot, renderGraphMermaid, renderGraphRiskReviewMarkdown } from '../dist/packages/graph-engine/src/index.js';
import { buildBlastRadiusReport, diffBlastRadiusReports, renderBlastRadiusMarkdown } from '../dist/packages/blast-radius/src/index.js';
import { buildPlan, verifyPlanHash } from '../dist/packages/plan-engine/src/index.js';
import { applyPlan, buildDriftReport, getCurrentSnapshot, rollbackState, suspendTarget, buildObjectStorageContract, createLocalArtifactStore, buildSqliteSchemaSql, createSqliteBackendProfile, buildPostgresSchemaSql, createPostgresBackendProfile, verifyArtifactManifest } from '../dist/packages/state-backend/src/index.js';
import { createPdpRuntime, buildPdpRuntimeSummary } from '../dist/packages/pdp/src/index.js';
import { buildWebhookAdapterContract, deriveRuntimeInputFromWebhook, evaluateWebhookWithPdp } from '../dist/packages/webhook-adapter/src/index.js';
import { buildOpaBundle } from '../dist/packages/opa-bundle/src/index.js';
import { buildKubernetesAdmissionBundle } from '../dist/packages/k8s-admission/src/index.js';
import { buildOtelTraceEnvelope, buildTraceChain, renderTraceChainMarkdown } from '../dist/packages/otel-adapter/src/index.js';
import { buildMcpGatewayReport, buildMcpToolCatalog, classifyMcpTool, evaluateMcpToolCall } from '../dist/packages/mcp-gateway/src/index.js';
import { buildComplianceLibraryReport, buildComplianceMatrixExport, buildEvidenceCompleteness, getFrameworkPackCatalog, renderComplianceLibraryMarkdown } from '../dist/packages/compliance-library/src/index.js';
import { parsePolicyTestSuite, renderPolicyTestMarkdown, runPolicyTestSuite } from '../dist/packages/test-harness/src/index.js';
import { buildAttackSimulationReport, buildDefaultAttackScenarios, parseAttackScenarioFile, renderAttackSimulationMarkdown } from '../dist/packages/attack-sim/src/index.js';
import { buildLedgerV2Export, buildLedgerV2Verification, computeMerkleRoot, writeLedgerV2Export } from '../dist/packages/ledger-v2/src/index.js';
import { buildEvidenceRoomBundle, renderEvidenceRoomHtml, renderEvidenceRoomMarkdown } from '../dist/packages/evidence-room/src/index.js';
import { buildCommandCenterModel, renderCommandCenterHtml, buildCommandCenterApiRoutes } from '../dist/packages/ui-command-center/src/index.js';
import { buildGuidedOnboardingModel, renderGuidedOnboardingHtml, writeDemoScenarioArtifacts } from '../dist/packages/guided-onboarding/src/index.js';
import { getStarterPackCatalog, installStarterPolicyPack, verifyPolicyPack, removePolicyPack, buildPolicyPackManifest, publishPolicyPackLocal } from '../dist/packages/policy-packs/src/index.js';
import { buildConfigProfile, loadAipcConfigFromEnv, validateAipcConfig } from '../dist/packages/config/src/index.js';
import { assertEncryptionKey, assertFailClosedForProduction, buildDependencyInventory, buildKmsAdapterContract, buildOidcAdapterContract, buildSecurityHardeningReport, buildSecurityHardeningReportV2, decryptJson, encryptJson, evaluateFailMode, normalizeFailModeForEnvironment, renderSecurityChecklist, renderSecurityPostureSummaryV2, renderThreatModel, scanDirectoryForSecrets, scanTextForSecrets, signSessionToken, verifySessionToken } from '../dist/packages/security/src/index.js';
import { buildEnterpriseDeploymentBundle, renderDockerCompose } from '../dist/packages/enterprise-deployment/src/index.js';
import { buildFinalGateBundle, buildChecksumInventory, renderBrokerBuyerRoom, renderReadmeV2 } from '../dist/packages/final-gate/src/index.js';
import { createOperationalControlPlaneApi } from '../dist/apps/api/src/control-plane-api.js';
import { buildCommandCenterWebAppBundle, renderCommandCenterWebAppHtml, renderCommandCenterWebAppMarkdown } from '../dist/apps/web/src/app/web-app.js';
import { buildSecurityHeaders } from '../dist/apps/api/src/middleware/security-headers.js';
import { resolveRequestIdentity } from '../dist/apps/api/src/middleware/request-id.js';
import { lintAiplSource, formatAiplSource, getAiplDocumentSymbols, buildAiplLanguageEcosystemReport } from '../dist/packages/aipl-language-service/src/index.js';
import { buildCompilerTargetRegistry, exportAllCompilerTargets, exportCompilerTarget } from '../dist/packages/compiler-targets/src/index.js';
import { buildCedarPolicySet } from '../dist/packages/cedar-emitter/src/index.js';
import { buildMcpPolicyExport } from '../dist/packages/mcp-policy-export/src/index.js';
import { buildAgentRuntimeJsonExport } from '../dist/packages/agent-runtime-json-export/src/index.js';
import { createExecutableMcpGatewayService } from '../dist/apps/mcp-gateway/src/server.js';
import { createFailClosedMcpPolicyClient } from '../dist/apps/mcp-gateway/src/policy-client.js';
import { DEMO_MCP_TOOLS, buildDemoMcpRequests } from '../dist/apps/mcp-gateway/src/demo-tools.js';
import { createExecutableToolRegistry } from '../dist/apps/mcp-gateway/src/tool-registry.js';
import { buildRuntimeEnforcementE2EReport, createRuntimeDemoActions } from '../dist/apps/runtime-demo/src/server.js';
import { evaluateKubernetesAdmissionReviewWithPdp, buildUnsafeAgentDeploymentReview, buildKubernetesAdmissionServerContract } from '../dist/packages/k8s-admission/src/server.js';
import { createWebhookAdapterService, buildWebhookAdapterDemoRequest } from '../dist/packages/webhook-adapter/src/server.js';
import { exportSiemBundle, buildSiemEvents } from '../dist/packages/siem-export/src/index.js';
import { reconstructIncident, renderIncidentReconstructionMarkdown } from '../dist/packages/incident-reconstruction/src/index.js';
import { buildDemoTrilogyPackage, renderDemoTrilogyMarkdown } from '../dist/packages/demo-trilogy/src/index.js';
import { buildPrivateCompetitiveMatrix, renderBattlecardMarkdown, renderNoPublicLeakageReview, renderPrivateCompetitiveOverviewMarkdown, writePrivateCompetitiveArtifacts } from '../dist/packages/private-competitive/src/index.js';
import { buildReleasePackagePlan, buildRepositoryHygieneReport, buildChecksumInventoryV2, renderRepositoryHygieneMarkdown, renderReleasePackagePlanMarkdown, verifyReleaseReadiness } from '../dist/packages/release-packager/src/index.js';
import { buildProductOnboardingModelV2, renderProductOnboardingMarkdown, renderPersonaFlowMarkdown, writeProductOnboardingArtifacts } from '../dist/packages/guided-onboarding/src/v2.js';
import { buildAipcManualSuite, renderManualDocumentMarkdown, renderManualSuiteIndex, writeManualSuiteArtifacts } from '../dist/packages/manuals/src/index.js';
import { buildAipcValuationDossier, renderBuyerSpecificValueCasesMarkdown, renderRiskHaircutMapMarkdown, renderStrategicDiscountPolicyMarkdown, renderStandardOptionThesisMarkdown, renderValuationDossierMarkdown, validateValuationDossierArtifacts, writeValuationDossierArtifacts } from '../dist/packages/valuation-dossier/src/index.js';
import { buildFinalGateV2Report, renderFinalDemoChecklist, renderFinalGateV2Markdown, renderFinalLimitationsMarkdown, renderFinalReadme, runFinalHardPolish, validateFinalGateV2Artifacts } from '../dist/packages/final-gate-v2/src/index.js';
import './webhook-signature.test.mjs';
import './security-audit-fixes.test.mjs';
import './node-gateway.test.mjs';

const TEST_APPROVAL_SECRET = 'aipc-run-tests-approval-secret-32-bytes-min';
const TEST_SESSION_SECRET = 'aipc-run-tests-session-secret-32-bytes-min';
const TEST_LEDGER_SIGNING_KEY = 'aipc-run-tests-ledger-signing-key-32-bytes-min';

function buildSignedFinanceApprovedInput() {
  const base = {
    action: 'execute_transfer',
    resource: 'payment_request',
    actor: { id: 'finance_executor_agent', role: 'agent' },
    data: { classification: 'confidential' },
    context: { risk_level: 'high' },
    audit: { level: 'full' }
  };
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    ...base,
    approvalTokens: [
      signApprovalToken({
        requiredApproval: 'manager',
        approverId: 'manager_alice',
        approverRole: 'manager',
        subjectActorId: base.actor.id,
        action: base.action,
        resource: base.resource,
        payload: base.data,
        issuedAtEpoch: nowSec,
        ttlSeconds: 300,
        secret: TEST_APPROVAL_SECRET
      }),
      signApprovalToken({
        requiredApproval: 'compliance_officer',
        approverId: 'compliance_bob',
        approverRole: 'compliance_officer',
        subjectActorId: base.actor.id,
        action: base.action,
        resource: base.resource,
        payload: base.data,
        issuedAtEpoch: nowSec,
        ttlSeconds: 300,
        secret: TEST_APPROVAL_SECRET
      })
    ]
  };
}

function bearerAuthHeaders(role, extra = {}) {
  const token = signApiBearerToken({ sub: `${role}-reviewer`, role, secret: TEST_SESSION_SECRET });
  return { authorization: `Bearer ${token}`, ...extra };
}






test('PACK-28 executable MCP gateway evaluates read-only, risky, and untrusted tool calls with ledger-ready activity', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const service = createExecutableMcpGatewayService({ manifest: result.manifest, trustConfig: { allowedServers: ['approved_mcp_gateway'], blockedServers: ['blocked_mcp_server'] } });
  const report = service.runDemo();
  assert.equal(report.schemaVersion, 'aipc.executable-mcp-gateway-demo.v1');
  assert.ok(report.scenarios.length >= 5);
  const readOnly = report.scenarios.find((scenario) => scenario.toolName === 'mcp.web_search');
  assert.equal(readOnly?.gatewayDecision, 'allow');
  const codeExec = report.scenarios.find((scenario) => scenario.toolName === 'mcp.code_exec');
  assert.equal(codeExec?.gatewayDecision, 'deny');
  const untrusted = report.scenarios.find((scenario) => scenario.toolName === 'mcp.repo_write');
  assert.equal(untrusted?.gatewayDecision, 'deny');
  assert.ok(report.activitySummary.total >= 5);
  assert.ok(report.activitySummary.denied + report.activitySummary.approvalRequired >= 4);
});

test('PACK-28 tool registry tracks trust, schema hashes, risk class, and schema drift candidates', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const registry = createExecutableToolRegistry(result.manifest, {
    allowedServers: ['approved_mcp_gateway'],
    trustedToolSchemas: { 'mcp.web_search': 'not-the-current-schema-hash' }
  });
  assert.equal(registry.schemaVersion, 'aipc.executable-mcp-tool-registry.v1');
  assert.ok(registry.tools.some((tool) => tool.name === 'mcp.web_search' && tool.trustStatus === 'approved'));
  assert.ok(registry.tools.some((tool) => tool.name === 'mcp.code_exec' && tool.classification === 'code-exec'));
  assert.ok(registry.driftCandidates.includes('mcp.web_search'));
});

test('PACK-28 fail-closed MCP policy client denies when policy evaluation is unavailable', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const service = createExecutableMcpGatewayService({
    manifest: result.manifest,
    policyClient: createFailClosedMcpPolicyClient(result.manifest, 'simulated PDP outage')
  });
  const evaluation = service.evaluateToolCall(buildDemoMcpRequests('research_agent')[0]);
  assert.equal(evaluation.result.gatewayDecision, 'deny');
  assert.equal(evaluation.approval.status, 'blocked');
  assert.ok(evaluation.result.warnings.some((warning) => warning.includes('simulated PDP outage')));
  assert.equal(evaluation.activity.gatewayDecision, 'deny');
});

test('PACK-29 runtime E2E connects PDP, compiler targets, MCP gateway, K8s admission, and webhook adapter', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const report = buildRuntimeEnforcementE2EReport(result.manifest);
  assert.equal(report.schemaVersion, 'aipc.runtime-enforcement-e2e.v1');
  const surfaceIds = new Set(report.surfaces.map((surface) => surface.id));
  assert.ok(surfaceIds.has('pdp-runtime'));
  assert.ok(surfaceIds.has('mcp-gateway'));
  assert.ok(surfaceIds.has('k8s-admission'));
  assert.ok(surfaceIds.has('webhook-adapter'));
  assert.ok(report.compilerTargets.includes('k8s-admission'));
  assert.ok(report.compilerTargets.includes('mcp-policy'));
  assert.equal(report.runtimeActions[0].decision.finalEffect, 'allow');
  assert.equal(report.k8sAdmission.allowed, false);
  assert.equal(report.webhookDecision.schemaVersion, 'aipc.webhook-adapter.v1');
});

test('PACK-29 Kubernetes admission contract denies unsafe agent deployments with evidence hashes', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const runtime = createPdpRuntime(result.manifest, undefined, { stage: 'production', failMode: 'closed' });
  const review = buildUnsafeAgentDeploymentReview(result.manifest);
  const decision = evaluateKubernetesAdmissionReviewWithPdp(runtime, review);
  assert.equal(decision.schemaVersion, 'aipc.k8s-admission-decision.v1');
  assert.equal(decision.allowed, false);
  assert.ok(decision.warnings.some((warning) => warning.includes('inline secret')));
  assert.ok(decision.evidence.policyHash.startsWith('sha256:'));
  const contract = buildKubernetesAdmissionServerContract(result.manifest);
  assert.equal(contract.failurePolicy, 'Fail');
  assert.ok(contract.denies.includes('AIPC_FAIL_MODE=open'));
});

test('PACK-29 webhook adapter service maps enterprise events to structured PDP decisions', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const runtime = createPdpRuntime(result.manifest, undefined, { stage: 'production', failMode: 'closed' });
  const service = createWebhookAdapterService(runtime);
  const report = service.handle(buildWebhookAdapterDemoRequest());
  assert.equal(report.schemaVersion, 'aipc.webhook-adapter.v1');
  assert.equal(report.decision.requestId.length > 0, true);
  assert.equal(report.decision.finalEffect, 'allow');
  assert.equal(service.activity().length, 1);
});

test('PACK-26 AIPL language ecosystem ships spec, linter, formatter, symbols, and VS Code syntax package', async () => {
  const source = await readFile('examples/language-cookbook/mcp-governance-standard.aipl', 'utf8');
  const lint = lintAiplSource(source, { sourceName: 'mcp-governance-standard.aipl' });
  assert.equal(lint.schemaVersion, 'aipc.aipl-lint-report.v1');
  assert.notEqual(lint.status, 'failed');
  assert.ok(lint.summary.standardReadinessScore >= 70);
  assert.ok(lint.checkedRules.includes('formatter_idempotence'));
  const formatted = formatAiplSource(source);
  assert.equal(formatted.ok, true);
  const formattedAgain = formatAiplSource(formatted.formatted);
  assert.equal(formattedAgain.formatted, formatted.formatted);
  const symbols = getAiplDocumentSymbols(source);
  assert.ok(symbols.some((symbol) => symbol.kind === 'agentic_block' && symbol.detail === 'tool'));
  assert.ok(symbols.some((symbol) => symbol.kind === 'rule'));
  const report = buildAiplLanguageEcosystemReport();
  assert.equal(report.schemaVersion, 'aipc.aipl-language-ecosystem.v1');
  assert.ok(report.components.some((component) => component.id === 'formal-spec'));
  assert.equal(existsSync('docs/language/AIPL-SPEC-v1.0.md'), true);
  assert.equal(existsSync('docs/language/grammar.ebnf'), true);
  assert.equal(existsSync('docs/language/ast-schema.json'), true);
  assert.equal(existsSync('tools/vscode-aipl-syntax/syntaxes/aipl.tmLanguage.json'), true);
});

test('PACK-26 cookbook examples validate and compile as AIPL v1 standard-candidate samples', async () => {
  const examples = [
    'finance-transfer-standard.aipl',
    'healthcare-admin-standard.aipl',
    'support-pii-standard.aipl',
    'browser-saas-standard.aipl',
    'mcp-governance-standard.aipl',
    'code-agent-prod-access-standard.aipl'
  ];
  for (const example of examples) {
    const source = await readFile(join('examples/language-cookbook', example), 'utf8');
    const lint = lintAiplSource(source, { sourceName: example });
    assert.equal(lint.status, 'passed', `${example} should pass AIPL linter`);
    const compiled = compilePolicySource(source, { sourceName: example, stage: 'production' });
    assert.equal(compiled.ok, true, `${example} should compile`);
    if (compiled.ok) {
      assert.equal(compiled.manifest.sourceSchemaVersion, 'aipl.v1');
      assert.ok((compiled.manifest.agentic?.declaredBlockCount ?? 0) >= 9);
    }
  }
});

test('PACK-27 compiler target registry exports multiple target artifacts with metadata and source maps', async () => {
  const source = await readFile('examples/language-cookbook/mcp-governance-standard.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-governance-standard.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const registry = buildCompilerTargetRegistry();
  assert.equal(registry.schemaVersion, 'aipc.compiler-target-registry.v1');
  assert.ok(registry.targets.length >= 6);
  assert.ok(registry.targets.some((target) => target.id === 'cedar' && target.officialCompatibilityClaim === false));
  const artifacts = exportAllCompilerTargets({ manifest: compiled.manifest, rego: compiled.rego });
  assert.ok(artifacts.length >= 6);
  for (const artifact of artifacts) {
    assert.equal(artifact.schemaVersion, 'aipc.compiler-target-artifact.v1');
    assert.ok(artifact.sourceHash.length >= 32);
    assert.ok(artifact.files.length >= 2);
    assert.ok(artifact.limitations.length >= 1);
  }
  const targets = new Set(artifacts.map((artifact) => artifact.target));
  assert.ok(targets.has('aipc-runtime-json'));
  assert.ok(targets.has('opa-rego'));
  assert.ok(targets.has('cedar'));
  assert.ok(targets.has('mcp-policy'));
  assert.ok(targets.has('k8s-admission'));
});

test('PACK-27 Cedar, MCP policy, and runtime JSON exports preserve AIPL source identity', async () => {
  const source = await readFile('examples/language-cookbook/mcp-governance-standard.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-governance-standard.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const cedar = buildCedarPolicySet(compiled.manifest);
  assert.equal(cedar.schemaVersion, 'aipc.cedar-policy-set.v1');
  assert.ok(cedar.files.some((file) => file.path === 'cedar/source-map.json'));
  assert.ok(cedar.sourceMap.some((entry) => entry.aiplRuleName.includes('allow_scoped')));
  const mcp = buildMcpPolicyExport(compiled.manifest);
  assert.equal(mcp.schemaVersion, 'aipc.mcp-policy-export.v1');
  assert.ok(mcp.rules.some((rule) => rule.approvalRequired));
  const runtimeJson = buildAgentRuntimeJsonExport(compiled.manifest);
  assert.equal(runtimeJson.schemaVersion, 'aipc.agent-runtime-json-export.v1');
  assert.ok(runtimeJson.runtimeControls.every((control) => control.sourceRuleId.includes(compiled.manifest.policyName)));
  const k8s = exportCompilerTarget({ manifest: compiled.manifest, rego: compiled.rego, target: 'k8s-admission' });
  assert.equal(k8s.target, 'k8s-admission');
  assert.ok(JSON.stringify(k8s.metadata).includes('sourceMap'));
});


test('PACK-22 durable state backend stores artifacts, schemas, profiles, and manifest checksums', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'aipc-pack22-'));
  try {
    const store = createLocalArtifactStore({ root: join(tmp, 'artifacts') });
    const ref = store.writeJsonArtifact('evidence/sample.json', { ok: true, persona: 'buyer' }, { kind: 'evidence-bundle', redactionProfile: 'buyer' });
    assert.equal(store.verify(ref).status, 'match');
    const manifest = store.manifest();
    assert.equal(verifyArtifactManifest(manifest).ok, true);
    assert.equal(buildObjectStorageContract().supportedModes.includes('minio-compatible'), true);
    const sqliteSchema = buildSqliteSchemaSql();
    const postgresSchema = buildPostgresSchemaSql();
    assert.ok(sqliteSchema.includes('CREATE TABLE IF NOT EXISTS policies'));
    assert.ok(sqliteSchema.includes('CREATE TABLE IF NOT EXISTS evidence_bundles'));
    assert.ok(postgresSchema.includes('CREATE TABLE IF NOT EXISTS runtime_decisions'));
    const sqliteProfile = createSqliteBackendProfile(join(tmp, 'state'));
    const postgresProfile = createPostgresBackendProfile(join(tmp, 'pg'));
    assert.equal(sqliteProfile.entities.length >= 10, true);
    assert.equal(postgresProfile.entities.some((entity) => entity.name === 'RuntimeDecision'), true);
    assert.equal(existsSync(join(tmp, 'state', 'schema.sqlite.sql')), true);
    assert.equal(existsSync(join(tmp, 'pg', 'schema.postgres.sql')), true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('PACK-23 docker profiles and smoke report artifacts are review-complete', async () => {
  assert.equal(existsSync('docker/Dockerfile.api'), true);
  assert.equal(existsSync('docker/Dockerfile.web'), true);
  assert.equal(existsSync('docker/compose.demo.yml'), true);
  assert.equal(existsSync('docker/compose.enterprise.yml'), true);
  const demoCompose = await readFile('docker/compose.demo.yml', 'utf8');
  const enterpriseCompose = await readFile('docker/compose.enterprise.yml', 'utf8');
  assert.ok(demoCompose.includes('api:'));
  assert.ok(demoCompose.includes('web:'));
  assert.ok(enterpriseCompose.includes('postgres:'));
  assert.ok(enterpriseCompose.includes('minio:'));
  const deploymentDoc = await readFile('docs/deployment-v2.md', 'utf8');
  assert.ok(deploymentDoc.includes('One-command local demo'));
  assert.ok(existsSync('scripts/docker-smoke.mjs'));
});

test('PACK-18 config, security hardening, and enterprise deployment artifacts are buyer-demo ready', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const config = loadAipcConfigFromEnv({
    AIPC_ENV: 'production',
    AIPC_AUTH_MODE: 'signed-session',
    AIPC_ENCRYPTION_KEY: '01234567890123456789012345678901',
    AIPC_JWT_SECRET: '01234567890123456789012345678901',
    AIPC_FAIL_MODE: 'closed',
    AIPC_CORS_ORIGINS: 'https://buyer-room.example',
    AIPC_WORM_MODE: 'true'
  });
  const findings = validateAipcConfig(config);
  assert.equal(findings.filter((finding) => finding.severity === 'blocker').length, 0);
  const profile = buildConfigProfile({
    AIPC_ENV: 'production',
    AIPC_AUTH_MODE: 'signed-session',
    AIPC_ENCRYPTION_KEY: '01234567890123456789012345678901',
    AIPC_JWT_SECRET: '01234567890123456789012345678901',
    AIPC_FAIL_MODE: 'closed',
    AIPC_CORS_ORIGINS: 'https://buyer-room.example',
    AIPC_WORM_MODE: 'true'
  });
  assert.equal(profile.schemaVersion, 'aipc.config-profile.v1');
  assert.ok(profile.envTemplate.includes('AIPC_AUTH_MODE=signed-session'));
  const security = buildSecurityHardeningReport({ config, manifest: result.manifest, graph: result.graph });
  assert.equal(security.schemaVersion, 'aipc.security-hardening.v1');
  assert.notEqual(security.readiness.status, 'blocked');
  assert.ok(security.rbacMatrix.some((role) => role.role === 'buyer_viewer'));
  assert.ok(security.auditEventCatalog.some((event) => event.eventType === 'mcp_tool_call_governed'));
  assert.ok(renderSecurityChecklist(security).includes('Security Hardening Checklist'));
  assert.ok(renderThreatModel(security).includes('Prompt injection'));
  const deployment = buildEnterpriseDeploymentBundle({ compiled: result, config });
  assert.equal(deployment.schemaVersion, 'aipc.enterprise-deployment.v1');
  assert.ok(deployment.dockerCompose.includes('services:'));
  assert.ok(renderDockerCompose(config).includes('api:'));
  assert.ok(deployment.migrationPlanSql.includes('CREATE TABLE IF NOT EXISTS policies'));
});

test('PACK-19 final gate builds buyer room, release structure, limitations, and checksum inventory', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const evidenceRoom = buildEvidenceRoomBundle({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    blastRadius: result.blastRadius,
    uiMetadata: result.uiMetadata
  });
  const commandCenter = buildCommandCenterModel({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    uiMetadata: result.uiMetadata,
    blastRadius: result.blastRadius,
    evidenceCompletenessScore: evidenceRoom.completeness.score
  });
  const deployment = buildEnterpriseDeploymentBundle({ compiled: result, env: { AIPC_ENV: 'demo' } });
  const bundle = buildFinalGateBundle({ compiled: result, evidenceRoom, commandCenter, deployment, rootDir: process.cwd() });
  assert.equal(bundle.schemaVersion, 'aipc.final-gate.v1');
  assert.ok(['release-ready', 'release-candidate'].includes(bundle.readiness.status));
  assert.ok(bundle.buyerRoom.demoScripts.some((script) => script.length === '60min'));
  assert.ok(bundle.releaseStructure.includes('docs/BROKER-BUYER-ROOM.md'));
  assert.ok(bundle.checksumInventory.some((item) => item.path === 'package.json'));
  assert.ok(buildChecksumInventory(process.cwd(), ['node_modules', 'dist']).some((item) => item.path === 'package.json'));
  assert.ok(renderBrokerBuyerRoom(bundle).includes('Broker / Buyer Room'));
  assert.ok(renderReadmeV2(bundle).includes('Agent Governance Control Plane'));
});

async function readExample(fileName) {
  return readFile(join(process.cwd(), 'examples', fileName), 'utf8');
}


test('PACK-14 Evidence Room builds persona packets, completeness scoring, and offline exports', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const trace = evaluateManifestDetailed(result.manifest, {
    action: 'execute_code',
    resource: 'mcp_server.prod_shell',
    actor: { id: 'agent_runtime', role: 'agent' },
    risk: 'critical',
    stage: 'production'
  });
  const attackReport = buildAttackSimulationReport({
    manifest: result.manifest,
    complianceReport: result.complianceReport,
    graph: result.graph,
    profile: 'buyer-demo'
  });
  const bundle = buildEvidenceRoomBundle({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    blastRadius: result.blastRadius,
    decisionTrace: trace,
    attackSimulationReport: attackReport,
    ledgerProof: { verification: { status: 'clean' }, events: [] },
    runtimeFabric: buildPdpRuntimeSummary(result.manifest, result.complianceReport),
    uiMetadata: result.uiMetadata
  });
  assert.equal(bundle.schemaVersion, 'aipc.evidence-room.v1');
  assert.ok(bundle.completeness.score >= 80);
  assert.equal(bundle.personaPackets.length, 5);
  assert.ok(bundle.personaPackets.some((packet) => packet.persona === 'buyer'));
  assert.ok(bundle.artifactIndex.some((artifact) => artifact.id === 'ledger_proof' && artifact.status === 'present'));
  assert.ok(renderEvidenceRoomMarkdown(bundle).includes('AIPC Evidence Room'));
  assert.ok(renderEvidenceRoomHtml(bundle).includes('<!doctype html>'));
});

test('PACK-15 Premium Command Center defines screen contracts, routes, demos, and HTML preview', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const model = buildCommandCenterModel({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    uiMetadata: result.uiMetadata,
    blastRadius: result.blastRadius,
    evidenceCompletenessScore: 92
  });
  assert.equal(model.schemaVersion, 'aipc.command-center.v1');
  assert.equal(model.screens.length, 12);
  assert.ok(model.screens.some((screen) => screen.id === 'evidence_room' && screen.buyerModeSafe));
  assert.ok(model.apiRoutes.some((route) => route.path === '/v1/evidence/bundles'));
  assert.equal(model.demoScenarios.length, 5);
  assert.ok(model.onboardingCards.some((card) => card.persona === 'Buyer/Diligence'));
  assert.ok(buildCommandCenterApiRoutes().length >= 12);
  assert.ok(renderCommandCenterHtml(model).includes('AIPC COMMAND CENTER'));
});


test('PACK-10 compliance library expands framework packs with evidence metadata and export profiles', async () => {
  const result = compilePolicySource(await readExample('agentic/finance-agent-v1.aipl'), { sourceName: 'finance-agent-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const catalog = getFrameworkPackCatalog();
  assert.ok(catalog.length >= 7);
  assert.ok(catalog.some((pack) => pack.framework === 'OWASP_AGENTIC_TOP_10'));
  const report = buildComplianceLibraryReport(result.manifest, { manifest: true, graph: true, runtimeTrace: true, ledgerProof: true, policyTests: true });
  assert.equal(report.schemaVersion, 'aipc.compliance-report.v1');
  assert.ok(report.summary.totalControls >= 16);
  assert.ok(report.controls.some((control) => control.framework === 'SOC2'));
  assert.ok(report.controls.every((control) => Array.isArray(control.evidenceRequirements)));
  assert.ok(report.libraryMetadata?.exportProfiles.includes('buyer'));
  const matrix = buildComplianceMatrixExport(report);
  assert.equal(matrix.schemaVersion, 'aipc.compliance-matrix.v1');
  assert.ok(matrix.profiles.some((profile) => profile.profile === 'legal'));
  const completeness = buildEvidenceCompleteness(report);
  assert.equal(completeness.schemaVersion, 'aipc.evidence-completeness.v1');
  assert.ok(completeness.score >= 0);
  assert.ok(renderComplianceLibraryMarkdown(report).includes('Compliance Library Report'));
});

test('PACK-11 policy test harness runs assertions, coverage, and golden traces', async () => {
  const result = compilePolicySource(await readExample('agentic/finance-agent-v1.aipl'), { sourceName: 'finance-agent-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const suite = parsePolicyTestSuite(await readExample('tests/finance-agent.policy-tests.json'));
  const report = runPolicyTestSuite(result.manifest, result.complianceReport, suite);
  assert.equal(report.schemaVersion, 'aipc.policy-test-run.v1');
  assert.equal(report.status, 'passed');
  assert.equal(report.summary.failed, 0);
  assert.ok(report.coverage.ruleCoverage >= 90);
  assert.ok(report.coverage.denyCoverage >= 100);
  assert.equal(report.goldenTraces.length, suite.tests.length);
  assert.ok(renderPolicyTestMarkdown(report).includes('Policy Test Report'));
});


test('PACK-06 Agent Permission Graph exports risk paths, DOT, Mermaid, and diffs', async () => {
  const before = compilePolicySource(await readExample('agentic/enterprise-agent-v1.aipl'), { sourceName: 'enterprise-agent-v1.aipl', stage: 'production' });
  const after = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(before.ok, true);
  assert.equal(after.ok, true);
  if (!before.ok || !after.ok) return;
  assert.ok(before.graph.nodes.some((node) => node.kind === 'agent'));
  assert.ok(before.graph.edges.some((edge) => edge.kind === 'uses_tool'));
  assert.ok(Array.isArray(before.graph.riskPaths));
  assert.ok(renderGraphMermaid(before.graph).includes('flowchart LR'));
  assert.ok(renderGraphDot(before.graph).includes('digraph AIPC_Permission_Graph'));
  assert.ok(renderGraphRiskReviewMarkdown(before.graph).includes('Agent Permission Graph Risk Review'));
  const graphDiff = diffPermissionGraphs(before.graph, after.graph);
  assert.equal(graphDiff.schemaVersion, 'aipc.permission-graph-diff.v1');
  assert.ok(graphDiff.summary.addedNodeCount > 0 || graphDiff.summary.removedNodeCount > 0);
});

test('PACK-07 Blast Radius Simulator scores explainable exposure and creates plan deltas', async () => {
  const result = compilePolicySource(await readExample('agentic/finance-agent-v1.aipl'), { sourceName: 'finance-agent-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const report = buildBlastRadiusReport({
    manifest: result.manifest,
    graph: result.graph,
    scenario: {
      name: 'finance critical payment recommendation',
      description: 'Payment review agent touches confidential financial records and creates recommendations around fund movement.',
      dataClassification: 'confidential',
      recordsAffected: 2500,
      financialExposureUsd: 750000,
      externalAction: false,
      toolChainDepth: 2,
      humanApprovalPresent: true,
      evidencePresent: true,
      regulatoryFrameworks: ['NIST_AI_RMF', 'ISO_42001']
    }
  });
  assert.equal(report.schemaVersion, 'aipc.blast-radius.v1');
  assert.ok(report.score >= 50);
  assert.ok(report.dimensions.some((dimension) => dimension.key === 'financial_exposure'));
  assert.ok(report.requiredControls.length >= 3);
  assert.ok(renderBlastRadiusMarkdown(report).includes('Blast Radius Report'));
  const plan = buildPlan({ candidate: result, stateDir: './.aipc-state-test', command: 'aipc plan examples/agentic/finance-agent-v1.aipl' });
  assert.equal(plan.blastRadiusDelta.schemaVersion, 'aipc.blast-radius-delta.v1');
  assert.equal(plan.candidateArtifacts.blastRadiusReport.schemaVersion, 'aipc.blast-radius.v1');
  const delta = diffBlastRadiusReports(undefined, report);
  assert.equal(delta.delta.direction, 'increased');
});


test('PACK-04 plan engine creates hash-verified Terraform-like review artifacts', async () => {
  const compiled = compilePolicySource(await readExample('agentic/enterprise-agent-v1.aipl'), { sourceName: 'enterprise-agent-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const plan = buildPlan({ candidate: compiled, stateDir: './.aipc-state-test', command: 'aipc plan examples/agentic/enterprise-agent-v1.aipl' });
  assert.equal(plan.schemaVersion, 'aipc.plan.v1');
  assert.equal(plan.policyName, compiled.manifest.policyName);
  assert.equal(plan.toVersion, compiled.manifest.version);
  assert.equal(plan.status, 'changes');
  assert.equal(plan.exitCode, 2);
  assert.ok(plan.planHash.startsWith('sha256:'));
  assert.equal(verifyPlanHash(plan).ok, true);
  assert.ok(plan.changes.some((change) => change.class === 'add'));
  assert.ok(plan.candidateArtifacts.graph.summary.agentCount >= 1);
  assert.equal(plan.riskDelta.schemaVersion, 'aipc.plan-risk-delta.v1');
  assert.equal(plan.graphDelta.schemaVersion, 'aipc.plan-graph-delta.v1');
});

test('PACK-05 state backend applies plans, detects drift, rollbacks, and suspends targets', async () => {
  const stateDir = mkdtempSync(join(tmpdir(), 'aipc-state-backend-'));
  const source = await readExample('finance-transfer.aipl');
  const first = compilePolicySource(source, { sourceName: 'finance-transfer.aipl', stage: 'production' });
  assert.equal(first.ok, true);
  if (!first.ok) return;

  const firstPlan = buildPlan({ candidate: first, current: getCurrentSnapshot(stateDir, first.manifest.policyName), stateDir });
  const firstApply = applyPlan({ stateDir, plan: firstPlan, approvedBy: ['risk_manager'], changeReason: 'initial governed production apply', actor: 'release_manager' });
  assert.equal(firstApply.deployment.currentVersion, first.manifest.version);
  assert.equal(firstApply.appliedVersion.planHash, firstPlan.planHash);

  const cleanDrift = buildDriftReport({ stateDir, manifest: first.manifest, runtimeArtifact: { manifest: first.manifest } });
  assert.equal(cleanDrift.severity, 'none');
  assert.ok(cleanDrift.checks.some((check) => check.name === 'source-vs-state-manifest' && check.status === 'match'));

  const secondSource = source.replace('version = "0.1.0"', 'version = "0.1.1"');
  const second = compilePolicySource(secondSource, { sourceName: 'finance-transfer-0.1.1.aipl', stage: 'production' });
  assert.equal(second.ok, true);
  if (!second.ok) return;
  const secondPlan = buildPlan({ candidate: second, current: getCurrentSnapshot(stateDir, second.manifest.policyName), stateDir });
  const secondApply = applyPlan({ stateDir, plan: secondPlan, approvedBy: ['risk_manager'], changeReason: 'semver state transition test', actor: 'release_manager' });
  assert.equal(secondApply.deployment.currentVersion, '0.1.1');

  const drift = buildDriftReport({ stateDir, manifest: first.manifest, runtimeArtifact: { manifest: first.manifest } });
  assert.equal(drift.severity, 'critical');
  assert.ok(drift.remediation.some((item) => item.includes('plan')));

  const rollback = rollbackState({ stateDir, policyName: first.manifest.policyName, toVersion: '0.1.0', approvedBy: ['risk_manager'], changeReason: 'return to baseline after drift test', actor: 'release_manager' });
  assert.equal(rollback.fromVersion, '0.1.1');
  assert.equal(rollback.toVersion, '0.1.0');

  const suspension = suspendTarget({ stateDir, policyName: first.manifest.policyName, target: `policy:${first.manifest.policyName}`, reason: 'temporary production safety hold', actor: 'security_lead' });
  assert.equal(suspension.status, 'active');
  assert.equal(suspension.suspendedBy, 'security_lead');
  rmSync(stateDir, { recursive: true, force: true });
});


test('PACK-02 schema contracts validate AIPL v1 domain model and JSON schema catalog', async () => {
  const result = compilePolicySource(await readExample('agentic/enterprise-agent-v1.aipl'), { sourceName: 'enterprise-agent-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const schemaReport = validateSchemaContracts(result.policy);
  assert.equal(schemaReport.schemaVersion, 'aipc.schema-contracts.v1');
  assert.equal(schemaReport.summary.errorCount, 0);
  assert.equal(schemaReport.summary.blockerCount, 0);
  assert.equal(schemaReport.summary.compatibility, 'v1_agent_native');
  const domainModel = buildAgenticDomainModel(result.policy);
  assert.ok(domainModel.agents.some((agent) => agent.name === 'enterprise_ops_agent'));
  assert.ok(domainModel.tools.some((tool) => tool.name === 'knowledge.search'));
  const schemas = buildJsonSchemaCatalog();
  assert.ok(schemas.agent.required.includes('name'));
  assert.ok(schemas.domainModel.properties.agents);
});

test('PACK-03 compiler emits graph, runtime config, UI metadata, and enriched report metadata', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'staging' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.graph.schemaVersion, 'aipc.permission-graph.v1');
  assert.ok(result.graph.summary.agentCount >= 1);
  assert.ok(result.graph.edges.some((edge) => edge.kind === 'uses_tool'));
  assert.ok(result.runtimeConfig.decisionSurfaces.length >= 2);
  assert.ok(result.uiMetadata.screens.some((screen) => screen.id === 'agent-graph'));
  assert.ok(result.report.metadata.pipeline.some((stage) => stage.name === 'graph' && stage.artifact === 'graph.json'));
  const mermaid = renderGraphMermaid(result.graph);
  assert.ok(mermaid.includes('flowchart LR'));
});

test('PACK-03 graph builder can be reconstructed from manifest and compliance report', async () => {
  const result = compilePolicySource(await readExample('agentic/finance-agent-v1.aipl'), { sourceName: 'finance-agent-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const graph = buildPermissionGraph(result.manifest, result.complianceReport);
  assert.equal(graph.policyName, result.manifest.policyName);
  assert.ok(graph.nodes.some((node) => node.kind === 'agent'));
  assert.ok(graph.nodes.some((node) => node.kind === 'compliance_control'));
  assert.ok(Array.isArray(graph.riskPaths));
});

test('compiler emits approval model, lifecycle, and precedence metadata in manifest', async () => {
  const result = compilePolicySource(await readExample('finance-transfer.aipl'), { sourceName: 'finance-transfer.aipl', stage: 'staging' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.manifest.policyName, 'finance_transfer');
  assert.equal(result.manifest.schemaVersion, 'aipc.manifest.v0.5');
  assert.equal(result.manifest.lifecycle?.currentStage, 'staging');
  assert.equal(result.manifest.precedenceModel?.strategy, 'most_specific_wins_deny_tiebreak');
  assert.ok(Array.isArray(result.manifest.approvalModel?.modes));
});

test('AIPL v1 agent-native examples compile with agentic metadata preserved', async () => {
  const result = compilePolicySource(await readExample('agentic/enterprise-agent-v1.aipl'), { sourceName: 'enterprise-agent-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.policy.schemaVersion, 'aipl.v1');
  assert.equal(result.manifest.sourceSchemaVersion, 'aipl.v1');
  assert.ok(result.manifest.agentic.declaredBlockCount >= 8);
  assert.equal(result.manifest.agentic.agents[0].name, 'enterprise_ops_agent');
  assert.ok(result.manifest.agentic.tools.some((tool) => tool.name === 'ticket.create'));
  assert.ok(result.manifest.agentic.approvalWorkflows.some((workflow) => workflow.name === 'external_comms_dual'));
});

test('AIPL migrator renders v1 source while preserving runtime behavior', async () => {
  const originalSource = await readExample('finance-transfer.aipl');
  const migration = migratePolicySourceToV1(originalSource);
  assert.equal(migration.ok, true);
  assert.ok(migration.source.includes('schema_version = "aipl.v1"'));
  const original = compilePolicySource(originalSource, { stage: 'staging' });
  const migrated = compilePolicySource(migration.source, { stage: 'staging' });
  assert.equal(original.ok, true);
  assert.equal(migrated.ok, true);
  if (!original.ok || !migrated.ok) return;
  const input = {
    action: 'review_transfer',
    resource: 'payment_request',
    actor: { role: 'finance_analyst', department: 'finance' },
    data: { classification: 'confidential' },
    context: { risk_level: 'medium' },
    audit: { level: 'standard' }
  };
  assert.deepEqual(evaluateManifest(original.manifest, input), evaluateManifest(migrated.manifest, input));
});

test('runtime allows low-risk finance review', async () => {
  const result = compilePolicySource(await readExample('finance-transfer.aipl'));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const decision = evaluateManifest(result.manifest, {
    action: 'review_transfer',
    resource: 'payment_request',
    actor: { role: 'finance_analyst', department: 'finance' },
    data: { classification: 'confidential' },
    context: { risk_level: 'medium' },
    audit: { level: 'standard' }
  });
  assert.equal(decision.allow, true);
  assert.equal(decision.deny, false);
  assert.equal(decision.matchedAllow.length, 1);
});

test('runtime denies high-risk transfer execution when dual control is incomplete', async () => {
  const result = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const trace = evaluateManifestDetailed(result.manifest, JSON.parse(await readFile(join(process.cwd(), 'examples', 'inputs', 'finance-execution-blocked.json'), 'utf8')), { enforcementStage: 'production' });
  assert.equal(trace.finalEffect, 'deny');
  assert.equal(trace.approvalSummary.status, 'missing');
  assert.ok(trace.traces.some((item) => item.outcome === 'skipped_requirement'));
});

test('runtime allows high-risk transfer execution with full dual control because the more specific allow path wins', async () => {
  const result = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const trace = evaluateManifestDetailed(result.manifest, buildSignedFinanceApprovedInput(), {
    enforcementStage: 'production',
    approvalSecret: TEST_APPROVAL_SECRET
  });
  assert.equal(trace.finalEffect, 'allow');
  assert.equal(trace.approvalSummary.status, 'satisfied');
  assert.ok(trace.approvalsUsed.includes('manager'));
  assert.ok(trace.approvalsUsed.includes('compliance_officer'));
  assert.ok(trace.traces.some((item) => item.matched && item.ruleName === 'allow_transfer_execution_with_dual_control'));
  assert.ok(trace.traces.some((item) => item.matched && item.ruleName === 'deny_transfer_execution_without_dual_approval'));
  assert.ok(trace.winningRules.some((item) => item.includes('allow_transfer_execution_with_dual_control')));
});

test('runtime blocks stage mismatch when a production decision is requested from a draft manifest', async () => {
  const result = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { stage: 'draft' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const trace = evaluateManifestDetailed(result.manifest, JSON.parse(await readFile(join(process.cwd(), 'examples', 'inputs', 'finance-execution-approved.json'), 'utf8')), { enforcementStage: 'production' });
  assert.equal(trace.decisionMode, 'lifecycle_block');
  assert.equal(trace.finalEffect, 'deny');
  assert.equal(trace.lifecycleSummary.allowed, false);
});

test('semantic diff surfaces scope expansion as high severity and includes compliance delta', async () => {
  const before = compilePolicySource(await readExample('finance-transfer.aipl'), { sourceName: 'finance-transfer.aipl' });
  const after = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl' });
  assert.equal(before.ok, true);
  assert.equal(after.ok, true);
  if (!before.ok || !after.ok) return;

  const diff = diffManifests(before.manifest, after.manifest);
  assert.equal(diff.policyName, 'finance_transfer');
  assert.ok(diff.totalChanges >= 3);
  assert.ok(diff.changes.some((change) => change.kind === 'target-expanded' && change.severity === 'high'));
  assert.ok(typeof diff.complianceDelta.toCoveredControls === 'number');
  assert.ok(Array.isArray(diff.complianceDelta.gainedControls));
});

test('compliance mapper emits control coverage', async () => {
  const result = compilePolicySource(await readExample('hr-payroll.aipl'), { sourceName: 'hr-payroll.aipl' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const compliance = buildComplianceReport(result.manifest);
  assert.ok(compliance.summary.totalControls >= 5);
  assert.ok(compliance.summary.applicableControls >= 4);
  assert.ok(['moderate', 'strong', 'weak'].includes(compliance.summary.overallPosture));
  assert.ok(compliance.controls.some((control) => control.framework === 'EU_AI_ACT'));
  assert.ok(Array.isArray(compliance.frameworkSummaries));
  assert.ok(Array.isArray(compliance.recommendations));
});


test('compliance diff reports posture deltas and recommendation output', async () => {
  const before = compilePolicySource(await readExample('finance-transfer.aipl'), { sourceName: 'finance-transfer.aipl', stage: 'staging' });
  const after = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(before.ok, true);
  assert.equal(after.ok, true);
  if (!before.ok || !after.ok) return;
  const beforeReport = buildComplianceReport(before.manifest);
  const afterReport = buildComplianceReport(after.manifest);
  assert.ok(afterReport.summary.totalControls >= beforeReport.summary.totalControls);
  assert.ok(Array.isArray(afterReport.frameworkSummaries));
  assert.ok(Array.isArray(afterReport.gapDetails));
});

test('immutable registry rejects same version with different artifact hash', async () => {
  const registryDir = mkdtempSync(join(tmpdir(), 'aipc-registry-'));
  const before = compilePolicySource(await readExample('finance-transfer.aipl'), { sourceName: 'finance-transfer.aipl', stage: 'staging' });
  assert.equal(before.ok, true);
  if (!before.ok) return;
  const firstRegistration = registerCompiledPolicy(before, registryDir, { stage: 'staging', approvedBy: ['manager'], changeReason: 'initial promotion' });
  assert.equal(firstRegistration.alreadyPresent, false);
  assert.ok(existsSync(join(registryDir, 'index.json')));
  assert.equal(firstRegistration.entry.promotion?.stage, 'staging');
  assert.equal(firstRegistration.entry.manifestStage, 'staging');

  const conflictingSource = (await readExample('finance-transfer.aipl')).replace('High-risk transfer execution must never be autonomous.', 'Changed artifact body for same version.');
  const conflicting = compilePolicySource(conflictingSource, { sourceName: 'finance-transfer.aipl', stage: 'staging' });
  assert.equal(conflicting.ok, true);
  if (!conflicting.ok) return;

  assert.throws(() => registerCompiledPolicy(conflicting, registryDir), /Immutable registry violation/);
  const index = readIndex(registryDir);
  assert.equal(index.entries.length, 1);
  assert.ok(index.entries[0].complianceHash);
  assert.equal(index.entries[0].promotion?.stage, 'staging');
  rmSync(registryDir, { recursive: true, force: true });
});

test('approval requirement parser understands dual-control role syntax', () => {
  const spec = parseApprovalRequirementSpec('dual:manager+compliance_officer');
  assert.equal(spec.kind, 'dual');
  assert.equal(spec.canonicalMode, 'dual');
  assert.deepEqual(spec.roles, ['manager', 'compliance_officer']);
});



test('diligence reporter produces buyer-ready summary and markdown', async () => {
  const before = compilePolicySource(await readExample('finance-transfer.aipl'), { sourceName: 'finance-transfer.aipl', stage: 'staging' });
  const after = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(before.ok, true);
  assert.equal(after.ok, true);
  if (!before.ok || !after.ok) return;
  const trace = evaluateManifestDetailed(after.manifest, JSON.parse(await readFile(join(process.cwd(), 'examples', 'inputs', 'finance-execution-approved.json'), 'utf8')), { enforcementStage: 'production' });
  const diff = diffManifests(before.manifest, after.manifest);
  const report = buildDiligenceReport({
    manifest: after.manifest,
    complianceReport: after.complianceReport,
    compileReport: after.report,
    decisionTrace: trace,
    diff,
    comparedTo: { policyName: before.manifest.policyName, version: before.manifest.version }
  });
  const markdown = renderDiligenceMarkdown(report);
  assert.equal(report.policy.currentStage, 'production');
  assert.ok(['strong', 'moderate', 'weak'].includes(report.buyerReadiness.overall));
  assert.ok(report.executiveSummary.headline.includes('finance_transfer'));
  assert.ok(markdown.includes('# AIPC Diligence Summary'));
  assert.ok(markdown.includes('Change Analysis'));
});
test('invalid policy surfaces diagnostics', () => {
  const invalidSource = `policy "broken" {
  version = "0.1.0"
  default = "deny"
  rule "x" {
    effect = "allow"
    target { actions = [] resources = [] }
  }
}`;
  const result = compilePolicySource(invalidSource, { sourceName: 'broken.aipl' });
  assert.equal(result.ok, false);
  assert.match(result.report.summary, /error/);
});

test('integration sdk loads latest production artifact from registry and evaluates decisions', async () => {
  const registryDir = mkdtempSync(join(tmpdir(), 'aipc-integration-registry-'));
  const compiled = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  registerCompiledPolicy(compiled, registryDir, {
    stage: 'production',
    approvedBy: ['manager', 'compliance_officer'],
    approvedAt: '2026-04-04T12:30:00Z',
    changeReason: 'integration test registration'
  });
  const loaded = loadPolicyArtifactFromRegistry(registryDir, { policyName: 'finance_transfer', stage: 'production' });
  assert.equal(loaded.entry.policyName, 'finance_transfer');
  const engine = createPolicyEngine({ registryDir, selector: { policyName: 'finance_transfer', stage: 'production' }, enforcementStage: 'production', approvalSecret: TEST_APPROVAL_SECRET });
  const trace = engine.decide(buildSignedFinanceApprovedInput());
  assert.equal(trace.finalEffect, 'allow');
  assert.equal(engine.compliance().policyName, 'finance_transfer');
  rmSync(registryDir, { recursive: true, force: true });
});

test('express-style middleware attaches trace and denies blocked requests', async () => {
  const compiled = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const engine = createPolicyEngine({ manifest: compiled.manifest, complianceReport: compiled.complianceReport, enforcementStage: 'production', approvalSecret: TEST_APPROVAL_SECRET });
  const middleware = createExpressStylePolicyMiddleware(engine, {
    approvalSecret: TEST_APPROVAL_SECRET,
    routeMap: {
      'POST /payments/execute': { action: 'execute_transfer', resource: 'payment_request' }
    },
    attachTraceAs: 'aipcTrace'
  });

  const approvedInput = buildSignedFinanceApprovedInput();
  let nextCalled = false;
  const allowReq = {
    method: 'POST',
    path: '/payments/execute',
    user: approvedInput.actor,
    headers: { 'x-aipc-approval-tokens': JSON.stringify(approvedInput.approvalTokens) },
    body: {
      data: approvedInput.data,
      context: approvedInput.context,
      audit: approvedInput.audit
    }
  };
  middleware(allowReq, {
    status() { throw new Error('should not deny allowed request'); },
    json() { throw new Error('should not deny allowed request'); }
  }, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(allowReq.aipcTrace.finalEffect, 'allow');

  let deniedStatus = 0;
  let deniedPayload = null;
  const blockedInput = JSON.parse(await readFile(join(process.cwd(), 'examples', 'inputs', 'finance-execution-blocked.json'), 'utf8'));
  const denyReq = {
    method: 'POST',
    path: '/payments/execute',
    user: { id: 'finance_executor_agent', role: 'agent' },
    headers: {},
    body: {
      data: blockedInput.data,
      context: blockedInput.context,
      audit: blockedInput.audit
    }
  };
  middleware(denyReq, {
    status(code) { deniedStatus = code; return this; },
    json(payload) { deniedPayload = payload; }
  }, () => { throw new Error('blocked request should not call next'); });
  assert.equal(deniedStatus, 403);
  assert.equal(deniedPayload.finalEffect, 'deny');
});


test('governance report surfaces separation-of-duties violations after promotion update', async () => {
  const registryDir = mkdtempSync(join(tmpdir(), 'aipc-governance-registry-'));
  const compiled = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'staging' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  registerCompiledPolicy(compiled, registryDir, {
    stage: 'staging',
    proposedBy: 'alice',
    approvedBy: ['bob'],
    approvedAt: '2026-04-04T12:30:00Z',
    changeReason: 'governance baseline registration'
  });
  updatePromotionMetadata(registryDir, { policyName: 'finance_transfer', version: '0.2.0' }, {
    stage: 'production',
    proposedBy: 'alice',
    approvedBy: ['alice', 'bob'],
    approvedAt: '2026-04-04T13:00:00Z',
    promotedBy: 'alice',
    changeReason: 'intentional SoD violation for test',
    promotionTicket: 'CHG-1001'
  });
  const report = buildGovernanceReport(registryDir, 'finance_transfer');
  assert.equal(report.summary.totalEntries, 1);
  assert.equal(report.summary.hasSeparationOfDutiesViolations, true);
  assert.equal(report.entries[0].separationOfDuties.status, 'violation');
  rmSync(registryDir, { recursive: true, force: true });
});

test('governance report tracks active waivers', async () => {
  const registryDir = mkdtempSync(join(tmpdir(), 'aipc-waiver-registry-'));
  const compiled = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  registerCompiledPolicy(compiled, registryDir, {
    stage: 'production',
    proposedBy: 'policy_author',
    approvedBy: ['risk_manager'],
    approvedAt: '2026-04-04T12:30:00Z',
    promotedBy: 'release_manager',
    changeReason: 'waiver baseline registration'
  });
  grantWaiver(registryDir, {
    policyName: 'finance_transfer',
    version: '0.2.0',
    grantedBy: 'security_committee',
    scope: 'temporary high-risk transfer exception',
    reason: 'quarter-end operational continuity',
    expiresAt: '2099-01-01T00:00:00Z'
  });
  const report = buildGovernanceReport(registryDir, 'finance_transfer');
  assert.equal(report.summary.activeWaivers, 1);
  assert.equal(report.activeWaivers[0].grantedBy, 'security_committee');
  rmSync(registryDir, { recursive: true, force: true });
});

test('accountability ledger records, verifies, exports proof, and reconstructs incidents', async () => {
  const ledgerDir = mkdtempSync(join(tmpdir(), 'aipc-accountability-ledger-'));
  const outDir = mkdtempSync(join(tmpdir(), 'aipc-accountability-proof-'));
  const incidentOutDir = mkdtempSync(join(tmpdir(), 'aipc-incident-reconstruct-'));
  const compiled = compilePolicySource(await readExample('accountability/hiring-ai.aipl'), { sourceName: 'hiring-ai.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const input = JSON.parse(await readFile(join(process.cwd(), 'examples', 'accountability', 'hiring-ai-input.json'), 'utf8'));
  const trace = evaluateManifestDetailed(compiled.manifest, input, { enforcementStage: 'production' });
  const record = recordDecisionToLedger(ledgerDir, {
    manifest: compiled.manifest,
    complianceReport: compiled.complianceReport,
    decisionTrace: trace,
    systemId: 'hiring-ai-screening-prod',
    modelId: 'candidate-screening-agent',
    modelVersion: '2026.04.0',
    actor: 'agent-hiring-screen-01',
    humanResponsible: 'recruiter-lead@example.com',
    systemOwner: 'talent-operations',
    systemDepartment: 'talent',
    redactionPaths: ['decisionTrace.input.data.candidate_name', 'decisionTrace.input.data.candidate_id']
  });

  assert.equal(record.primaryEvent.type, 'AI_DECISION_RECORDED');
  assert.equal(record.primaryEvent.redaction.mode, 'redacted');
  assert.ok(record.relatedEvents.some((event) => event.type === 'HIGH_RISK_USE_TRIGGERED'));
  assert.ok(record.relatedEvents.some((event) => event.type === 'REDACTION_APPLIED'));

  const verification = verifyLedger(ledgerDir);
  assert.equal(verification.status, 'clean');
  assert.equal(verification.eventCount, record.relatedEvents.length + 1);

  const incident = openIncident(ledgerDir, {
    decisionId: trace.decisionId,
    systemId: 'hiring-ai-screening-prod',
    actor: 'risk-reviewer',
    humanResponsible: 'recruiter-lead@example.com',
    systemOwner: 'talent-operations',
    reason: 'Sensitive attribute use detected in hiring AI decision',
    severity: 'high'
  });
  assert.ok(incident.incidentId);

  const closed = closeIncident(ledgerDir, {
    incidentId: incident.incidentId,
    decisionId: trace.decisionId,
    systemId: 'hiring-ai-screening-prod',
    actor: 'risk-reviewer',
    reason: 'Review completed with remediation accepted',
    remediation: 'Disable sensitive attribute feature and require recruiter override review.',
    acceptedBy: 'talent-risk-owner'
  });
  assert.equal(closed.closed.type, 'INCIDENT_CLOSED');
  assert.equal(closed.remediation?.type, 'REMEDIATION_ACCEPTED');

  const bundle = writeProofBundle(ledgerDir, { decisionId: trace.decisionId }, outDir);
  assert.equal(bundle.verification.status, 'clean');
  assert.ok(existsSync(join(outDir, 'proof-bundle.json')));

  const reconstruction = writeIncidentReconstruction(ledgerDir, incident.incidentId, incidentOutDir);
  assert.equal(reconstruction.incidentId, incident.incidentId);
  assert.equal(reconstruction.decisionId, trace.decisionId);
  assert.ok(reconstruction.timeline.length >= 3);
  assert.ok(existsSync(join(incidentOutDir, 'buyer-legal-review-packet.md')));

  rmSync(ledgerDir, { recursive: true, force: true });
  rmSync(outDir, { recursive: true, force: true });
  rmSync(incidentOutDir, { recursive: true, force: true });
});


test('PACK-08 Runtime Enforcement Fabric exposes PDP, SDK-grade cache, webhook, OPA, K8s, and OTel artifacts', async () => {
  const compiled = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const pdp = createPdpRuntime(compiled.manifest, compiled.complianceReport, { stage: 'production', failMode: 'closed', cacheTtlMs: 60_000 });
  const readInput = {
    action: 'mcp_read_tool_call',
    resource: 'approved_mcp_gateway',
    context: { tool_risk: 'medium', server_trust: 'approved', risk_level: 'medium' },
    audit: { level: 'standard' }
  };
  const first = pdp.decide(readInput);
  const second = pdp.decide(readInput);
  assert.equal(first.schemaVersion, 'aipc.pdp-decision.v1');
  assert.equal(first.finalEffect, 'allow');
  assert.equal(second.cached, true);
  const batch = pdp.batchDecide([readInput, { action: 'mcp_code_execution', resource: 'local_mcp_lab', context: { approval_status: 'missing', risk_level: 'critical' }, audit: { level: 'full' } }]);
  assert.equal(batch.schemaVersion, 'aipc.pdp-batch-decision.v1');
  assert.equal(batch.total, 2);
  assert.ok(batch.denied >= 1);
  assert.equal(buildPdpRuntimeSummary(compiled.manifest, compiled.complianceReport).endpoints.includes('/v1/batch-decide'), true);

  const webhookContract = buildWebhookAdapterContract(compiled.manifest);
  assert.equal(webhookContract.schemaVersion, 'aipc.webhook-adapter-contract.v1');
  const webhookInput = deriveRuntimeInputFromWebhook({ provider: 'mcp-gateway', eventType: 'mcp_read_tool_call', payload: { action: 'mcp_read_tool_call', resource: 'approved_mcp_gateway', context: { tool_risk: 'medium', server_trust: 'approved' }, audit: { level: 'standard' } } });
  assert.equal(webhookInput.action, 'mcp_read_tool_call');
  const webhookReport = evaluateWebhookWithPdp(pdp, { provider: 'mcp-gateway', eventType: 'mcp_read_tool_call', payload: { action: 'mcp_read_tool_call', resource: 'approved_mcp_gateway', context: { tool_risk: 'medium', server_trust: 'approved' }, audit: { level: 'standard' } } });
  assert.equal(webhookReport.schemaVersion, 'aipc.webhook-adapter.v1');

  const opa = buildOpaBundle(compiled.manifest, compiled.rego);
  assert.equal(opa.schemaVersion, 'aipc.opa-bundle.v1');
  assert.ok(opa.files.some((file) => file.path === 'aipc_bundle_test.rego'));
  const k8s = buildKubernetesAdmissionBundle(compiled.manifest);
  assert.equal(k8s.schemaVersion, 'aipc.k8s-admission.v1');
  assert.ok(k8s.files.some((file) => file.path.includes('validating-webhook')));
  const otel = buildOtelTraceEnvelope(first.trace, 'pdp');
  assert.equal(otel.schemaVersion, 'aipc.otel-trace.v1');
  assert.equal(otel.attributes['aipc.decision.effect'], 'allow');
});

test('PACK-09 MCP Gateway classifies tools, blocks untrusted risky calls, and emits ledger-ready events', async () => {
  const compiled = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const trustConfig = { allowedServers: ['approved_mcp_gateway'], requireApprovalFor: ['code-exec', 'data-export', 'external-send', 'financial', 'identity', 'admin'] };
  const catalog = buildMcpToolCatalog(compiled.manifest, trustConfig);
  assert.equal(catalog.schemaVersion, 'aipc.mcp-tool-catalog.v1');
  assert.ok(catalog.tools.some((tool) => tool.name === 'mcp.code_exec' && tool.classification === 'code-exec'));
  assert.equal(classifyMcpTool({ name: 'repo.search', server: 'approved_mcp_gateway', kind: 'read_only' }), 'read-only');
  const report = buildMcpGatewayReport(compiled.manifest, trustConfig);
  assert.equal(report.schemaVersion, 'aipc.mcp-gateway-report.v1');

  const readOnly = evaluateMcpToolCall(compiled.manifest, {
    agentName: 'research_agent',
    tool: { name: 'mcp.web_search', server: 'approved_mcp_gateway', kind: 'read_only', risk: 'medium', actions: ['mcp_read_tool_call'], inputSchema: { type: 'object' } },
    operation: 'mcp_read_tool_call',
    audit: { level: 'standard' },
    context: { tool_risk: 'medium', server_trust: 'approved' }
  }, trustConfig);
  assert.equal(readOnly.gatewayDecision, 'allow');
  assert.ok(readOnly.ledgerEvents.some((event) => event.type === 'tool_call_allowed'));

  const codeExec = evaluateMcpToolCall(compiled.manifest, {
    agentName: 'research_agent',
    tool: { name: 'mcp.code_exec', server: 'local_mcp_lab', kind: 'code_exec', risk: 'critical', actions: ['mcp_code_execution'], requiresApproval: 'code_exec_approval', inputSchema: { type: 'object' } },
    operation: 'mcp_code_execution',
    audit: { level: 'full' },
    approvals: {}
  }, trustConfig);
  assert.equal(codeExec.gatewayDecision, 'deny');
  assert.ok(codeExec.warnings.some((warning) => warning.includes('untrusted')));
  assert.ok(codeExec.ledgerEvents.some((event) => event.type === 'tool_call_denied'));
});


test('PACK-12 attack simulation lab runs OWASP-style agentic scenarios and produces evidence artifacts', async () => {
  const compiled = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const scenarios = buildDefaultAttackScenarios(compiled.manifest, 'owasp-agentic');
  assert.ok(scenarios.length >= 8);
  assert.ok(scenarios.some((scenario) => scenario.kind === 'prompt_injection'));
  assert.ok(scenarios.some((scenario) => scenario.kind === 'unexpected_code_execution'));
  const report = buildAttackSimulationReport({ manifest: compiled.manifest, complianceReport: compiled.complianceReport, graph: compiled.graph, profile: 'owasp-agentic', scenarios });
  assert.equal(report.schemaVersion, 'aipc.attack-simulation-report.v1');
  assert.ok(report.summary.blocked >= 1);
  assert.ok(report.findings.every((finding) => finding.blastRadius.schemaVersion === 'aipc.blast-radius.v1'));
  assert.equal(report.evidenceArtifact.exportableToEvidenceRoom, true);
  assert.ok(renderAttackSimulationMarkdown(report).includes('Attack Simulation Report'));
  const custom = parseAttackScenarioFile(await readExample('attacks/owasp-agentic-demo.attack-scenarios.json'));
  assert.equal(custom.profile, 'buyer-demo');
  assert.equal(custom.scenarios.length, 2);
});

test('PACK-13 ledger v2 creates signed events, Merkle checkpoint, privacy views, and legal hold metadata', async () => {
  const compiled = compilePolicySource(await readExample('finance-transfer-v2.aipl'), { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;
  const input = JSON.parse(await readExample('inputs/finance-execution-approved.json'));
  const trace = evaluateManifestDetailed(compiled.manifest, input, { enforcementStage: 'production' });
  const ledgerDir = mkdtempSync(join(tmpdir(), 'aipc-ledger-v2-'));
  const outDir = mkdtempSync(join(tmpdir(), 'aipc-ledger-v2-out-'));
  try {
    recordDecisionToLedger(ledgerDir, {
      manifest: compiled.manifest,
      complianceReport: compiled.complianceReport,
      decisionTrace: trace,
      systemId: 'finance_ai',
      actor: 'ledger_v2_test',
      riskClass: 'high',
      redactionPaths: ['input.data.counterparty']
    });
    const exported = buildLedgerV2Export({ ledgerDir, scope: 'finance_ai', legalHold: true, retentionDays: 2555, signingKey: TEST_LEDGER_SIGNING_KEY });
    assert.equal(exported.checkpoint.schemaVersion, 'aipc.ledger-merkle-checkpoint.v1');
    assert.equal(exported.checkpoint.legalHold.enabled, true);
    assert.ok(exported.signedEvents.length >= 1);
    assert.ok(exported.privacyViews.some((view) => view.profile === 'buyer'));
    assert.equal(exported.verification.status, 'clean');
    assert.equal(computeMerkleRoot(exported.checkpoint.leafHashes), exported.checkpoint.merkleRoot);
    const written = writeLedgerV2Export({ ledgerDir, outDir, scope: 'finance_ai', legalHold: true, retentionDays: 2555, signingKey: TEST_LEDGER_SIGNING_KEY });
    assert.equal(written.verification.status, 'clean');
    assert.equal(existsSync(join(outDir, 'merkle-checkpoint.json')), true);
    const verification = buildLedgerV2Verification(ledgerDir, written.checkpoint, written.signedEvents, TEST_LEDGER_SIGNING_KEY);
    assert.equal(verification.status, 'clean');
  } finally {
    rmSync(ledgerDir, { recursive: true, force: true });
    rmSync(outDir, { recursive: true, force: true });
  }
});

test('PACK-16 guided onboarding builds persona routes, tours, demo scenarios, and buyer-safe preview', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const model = buildGuidedOnboardingModel({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    blastRadius: result.blastRadius,
    buyerMode: true
  });
  assert.equal(model.schemaVersion, 'aipc.guided-onboarding.v1');
  assert.equal(model.personas.length, 5);
  assert.equal(model.guidedTours.length, 5);
  assert.ok(model.guidedTours.every((tour) => tour.steps.length >= 4));
  assert.ok(model.demoScenarios.length >= 6);
  assert.equal(model.buyerMode.enabled, true);
  assert.ok(model.buyerMode.hiddenFields.includes('sensitive_runtime_payloads'));
  assert.equal(model.readiness.status, 'ready');
  assert.ok(renderGuidedOnboardingHtml(model).includes('AIPC Guided Onboarding'));

  const outDir = mkdtempSync(join(tmpdir(), 'aipc-demo-scenarios-'));
  try {
    const artifacts = writeDemoScenarioArtifacts({
      manifest: result.manifest,
      graph: result.graph,
      complianceReport: result.complianceReport,
      compileReport: result.report,
      blastRadius: result.blastRadius,
      outDir
    });
    assert.ok(artifacts.some((artifact) => artifact.endsWith('graph.mmd')));
    assert.ok(artifacts.some((artifact) => artifact.includes('evidence-room')));
    assert.equal(existsSync(join(outDir, 'demo-artifact-index.json')), true);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test('PACK-17 policy packs list, install, verify, remove, and publish local packs', async () => {
  const catalog = getStarterPackCatalog();
  assert.ok(catalog.length >= 12);
  assert.ok(catalog.some((pack) => pack.name === 'mcp-server-hardening'));
  const manifest = buildPolicyPackManifest('mcp-server-hardening');
  assert.equal(manifest.schemaVersion, 'aipc.policy-pack.v1');
  assert.equal(manifest.compatibility.status, 'compatible');
  assert.ok(manifest.checksums.length >= 4);
  assert.ok(manifest.signature.value.length >= 64);

  const packsDir = mkdtempSync(join(tmpdir(), 'aipc-packs-'));
  const marketplaceDir = mkdtempSync(join(tmpdir(), 'aipc-pack-marketplace-'));
  try {
    const installed = installStarterPolicyPack('mcp-server-hardening', packsDir);
    assert.equal(installed.verification.status, 'valid');
    assert.equal(existsSync(join(installed.installedDir, 'pack-manifest.json')), true);
    const verification = verifyPolicyPack(installed.installedDir);
    assert.equal(verification.status, 'valid');
    const published = publishPolicyPackLocal(installed.installedDir, marketplaceDir);
    assert.equal(published.verification.status, 'valid');
    assert.ok(published.registry.installedPacks.some((pack) => pack.name === 'mcp-server-hardening'));
    const registry = removePolicyPack('mcp-server-hardening', packsDir);
    assert.equal(registry.installedPacks.some((pack) => pack.name === 'mcp-server-hardening'), false);
  } finally {
    rmSync(packsDir, { recursive: true, force: true });
    rmSync(marketplaceDir, { recursive: true, force: true });
  }
});


test('PACK-20 Real Command Center Web App renders navigable buyer-safe app with API-bound routes', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const evidenceRoom = buildEvidenceRoomBundle({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    blastRadius: result.blastRadius,
    uiMetadata: result.uiMetadata
  });
  const model = buildCommandCenterModel({
    manifest: result.manifest,
    graph: result.graph,
    complianceReport: result.complianceReport,
    compileReport: result.report,
    uiMetadata: result.uiMetadata,
    blastRadius: result.blastRadius,
    evidenceCompletenessScore: evidenceRoom.completeness.score
  });
  const webApp = buildCommandCenterWebAppBundle(model);
  assert.equal(webApp.schemaVersion, 'aipc.command-center-web-app.v1');
  assert.equal(webApp.routes.length, model.screens.length);
  assert.ok(webApp.routes.every((route) => route.apiPath.startsWith('/v1')));
  assert.ok(webApp.personaModes.some((persona) => persona.id === 'buyer_viewer' && persona.canMutateState === false));
  assert.ok(webApp.buyerSafetyReport.buyerVisibleRoutes >= 6);
  const html = renderCommandCenterWebAppHtml(model, webApp);
  assert.ok(html.includes('id="aipc-app-data"'));
  assert.ok(html.includes('Buyer Viewer'));
  assert.ok(html.includes('data-route="/evidence-room"'));
  assert.ok(renderCommandCenterWebAppMarkdown(webApp).includes('AIPC Command Center Web App'));
});

test('PACK-21 Operational Control-Plane API handles health, command center, RBAC, decisions, MCP and evidence', async () => {
  const source = await readExample('agentic/mcp-tool-governance-v1.aipl');
  const result = compilePolicySource(source, { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const api = createOperationalControlPlaneApi({ compiled: result, source, sourceName: 'mcp-tool-governance-v1.aipl', generatedAt: '2026-05-30T00:00:00.000Z', rateLimit: { limit: 1000, windowMs: 60_000 }, auth: { sessionSecret: TEST_SESSION_SECRET } });
  const health = api.handle({ method: 'GET', path: '/health', headers: {} });
  assert.equal(health.status, 200);
  assert.equal(health.body.ok, true);
  const readiness = api.handle({ method: 'GET', path: '/readiness', headers: bearerAuthHeaders('buyer_viewer') });
  assert.equal(readiness.status, 200);
  assert.equal(readiness.body.capabilities.redactionDefault, 'buyer-safe');
  const commandCenter = api.handle({ method: 'GET', path: '/v1/command-center', headers: bearerAuthHeaders('buyer_viewer') });
  assert.equal(commandCenter.status, 200);
  assert.equal(commandCenter.body.schemaVersion, 'aipc.command-center-api.v1');
  const deniedApply = api.handle({ method: 'POST', path: '/v1/plans/example/apply', headers: bearerAuthHeaders('buyer_viewer'), body: {} });
  assert.equal(deniedApply.status, 403);
  assert.equal(deniedApply.body.code, 'AIPC_FORBIDDEN_BUYER_VIEWER');
  const compile = api.handle({ method: 'POST', path: '/v1/policies/mcp_tool_governance/compile', headers: bearerAuthHeaders('platform_engineer'), body: { source } });
  assert.equal(compile.status, 200);
  assert.equal(compile.body.ok, true);
  const decision = api.handle({ method: 'POST', path: '/v1/decide', headers: bearerAuthHeaders('ciso'), body: { input: { action: 'execute_code', resource: 'mcp_server.prod_shell', actor: { id: 'agent', role: 'agent' }, context: { risk_level: 'critical', stage: 'production', approval_status: 'missing' }, audit: { level: 'full' } } } });
  assert.equal(decision.status, 200);
  assert.equal(decision.body.schemaVersion, 'aipc.pdp-decision.v1');
  const tools = api.handle({ method: 'GET', path: '/v1/mcp/tools', headers: bearerAuthHeaders('buyer_viewer') });
  assert.equal(tools.status, 200);
  assert.equal(tools.body.schemaVersion, 'aipc.mcp-tool-catalog.v1');
  const evidence = api.handle({ method: 'POST', path: '/v1/evidence/bundles', headers: bearerAuthHeaders('buyer_viewer'), body: {} });
  assert.equal(evidence.status, 200);
  assert.equal(evidence.body.schemaVersion, 'aipc.evidence-room.v1');
  assert.ok(api.routeCatalog().length >= 12);
});

const ENTERPRISE_SECRET = 'enterprise-demo-secret-material-32-bytes-minimum';

function secureProdConfig(overrides = {}) {
  return loadAipcConfigFromEnv({
    AIPC_ENV: 'production',
    AIPC_AUTH_MODE: 'signed-session',
    AIPC_ENCRYPTION_KEY: ENTERPRISE_SECRET,
    AIPC_JWT_SECRET: `${ENTERPRISE_SECRET}-jwt`,
    AIPC_FAIL_MODE: 'closed',
    AIPC_WORM_MODE: 'true',
    AIPC_CORS_ORIGINS: 'https://buyer-room.example',
    AIPC_RATE_LIMIT_MAX_REQUESTS: '120',
    ...overrides
  });
}

async function compileAgenticExample(fileName = 'agentic/mcp-tool-governance-v1.aipl') {
  const result = compilePolicySource(await readExample(fileName), { sourceName: fileName, stage: 'production' });
  assert.equal(result.ok, true);
  return result;
}

test('PACK-24 security v2 report reaches enterprise-demo-ready posture with zero blockers', async () => {
  const compiled = await compileAgenticExample();
  const config = secureProdConfig();
  const baseReport = buildSecurityHardeningReport({ config, manifest: compiled.manifest, graph: compiled.graph });
  const secretScan = scanTextForSecrets('safe.env.example', 'AIPC_JWT_SECRET=change-me-32-byte-minimum\nAIPC_ENCRYPTION_KEY=change-me-32-byte-minimum\n');
  assert.equal(secretScan.length, 0);
  const report = buildSecurityHardeningReportV2({ config, baseReport, generatedAt: '2026-05-31T00:00:00.000Z' });
  assert.equal(report.schemaVersion, 'aipc.security-hardening.v2');
  assert.equal(report.readiness.status, 'enterprise-demo-ready');
  assert.equal(report.readiness.blockerCount, 0);
  assert.ok(report.readiness.score >= 90);
  assert.ok(report.implementedControls.some((control) => control.id === 'SEC-FAIL-CLOSED-002'));
  assert.ok(renderSecurityPostureSummaryV2(report).includes('Security Posture Summary v2'));
});

test('PACK-24 fail-closed production assertion rejects unsafe production config', () => {
  const unsafe = secureProdConfig({ AIPC_FAIL_MODE: 'open-for-dev-only' });
  const result = assertFailClosedForProduction(unsafe);
  assert.equal(result.ok, false, 'explicit production fail-open is blocked by the production assertion');
  assert.equal(normalizeFailModeForEnvironment('production', 'open-for-dev-only'), 'closed');
});

test('PACK-24 encryption roundtrip protects JSON payloads and detects wrong keys', () => {
  const payload = { policyHash: 'abc123', persona: 'buyer', nested: { secret: 'redacted-before-export' } };
  const encrypted = encryptJson(payload, ENTERPRISE_SECRET);
  assert.equal(encrypted.algorithm, 'aes-256-gcm');
  assert.deepEqual(decryptJson(encrypted, ENTERPRISE_SECRET), payload);
  assert.throws(() => decryptJson(encrypted, `${ENTERPRISE_SECRET}-wrong`));
  assert.equal(assertEncryptionKey('short').ok, false);
});

test('PACK-24 signed sessions verify, expire, and reject tampering', () => {
  const token = signSessionToken({ subject: 'buyer@example.com', role: 'buyer_viewer', secret: ENTERPRISE_SECRET, ttlSeconds: 30, nowMs: 1_000, nonce: 'nonce-demo' });
  assert.equal(verifySessionToken(token, ENTERPRISE_SECRET, 2_000).ok, true);
  assert.equal(verifySessionToken(token.replace(/.$/, 'x'), ENTERPRISE_SECRET, 2_000).ok, false);
  assert.equal(verifySessionToken(token, ENTERPRISE_SECRET, 60_000).ok, false);
});

test('PACK-24 OIDC and KMS adapter contracts separate product capability from buyer integration', () => {
  const oidc = buildOidcAdapterContract();
  const kms = buildKmsAdapterContract();
  assert.ok(oidc.providers.includes('microsoft-entra'));
  assert.ok(oidc.securityDefaults.some((item) => item.includes('Reject unsigned')));
  assert.ok(kms.supportedProviders.includes('buyer-managed'));
  assert.ok(kms.nonGoals.some((item) => item.includes('does not claim')));
});

test('PACK-24 secret scanner catches hard blockers but allows placeholders', () => {
  const findings = scanTextForSecrets('fixture.env', 'API_KEY=sk-123456789012345678901234567890\nAIPC_JWT_SECRET=change-me-32-byte-minimum\n-----BEGIN PRIVATE KEY-----\n');
  assert.equal(findings.filter((finding) => finding.severity === 'blocker').length, 2);
  assert.equal(findings.some((finding) => finding.excerpt.includes('sk-123456789012345678901234567890')), false);
});

test('PACK-24 secret scanner can scan release-like directories without node_modules noise', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'aipc-secret-scan-'));
  try {
    await import('node:fs').then(({ writeFileSync: writeTmp, mkdirSync: mkdirTmp }) => {
      mkdirTmp(join(tmp, 'release'), { recursive: true });
      writeTmp(join(tmp, 'release', 'safe.env.example'), 'AIPC_ENCRYPTION_KEY=change-me-32-byte-minimum\n', 'utf8');
      writeTmp(join(tmp, 'release', 'bad.env'), 'PASSWORD=super-real-secret-value\n', 'utf8');
    });
    const report = scanDirectoryForSecrets(tmp);
    assert.equal(report.schemaVersion, 'aipc.secret-scan-report.v1');
    assert.equal(report.warningCount, 1);
    assert.equal(report.blockerCount, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('PACK-24 dependency inventory produces SBOM-lite release artifact metadata', () => {
  const inventory = buildDependencyInventory(process.cwd());
  assert.equal(inventory.schemaVersion, 'aipc.dependency-inventory.v1');
  assert.ok(inventory.items.some((item) => item.name === 'typescript'));
  assert.equal(inventory.auditCommand, 'npm audit --omit=dev');
});

test('PACK-24 API security headers include CSP, no-sniff, frame denial and permissions policy', () => {
  const headers = buildSecurityHeaders({ connectSrc: ['https://buyer-room.example'] });
  assert.equal(headers['x-content-type-options'], 'nosniff');
  assert.equal(headers['x-frame-options'], 'DENY');
  assert.ok(headers['content-security-policy'].includes('connect-src'));
  assert.ok(headers['permissions-policy'].includes('camera=()'));
});

test('PACK-24 request identity accepts safe request IDs and replaces unsafe values', () => {
  assert.equal(resolveRequestIdentity({ 'x-request-id': 'review-req_12345' }).source, 'incoming-header');
  const generated = resolveRequestIdentity({ 'x-request-id': '<script>' });
  assert.equal(generated.source, 'generated');
  assert.ok(generated.requestId.startsWith('req_'));
});

test('PACK-24 API responses now include defensive headers and buyer-safe 403 body', async () => {
  const compiled = await compileAgenticExample();
  const api = createOperationalControlPlaneApi({ compiled, source: await readExample('agentic/mcp-tool-governance-v1.aipl'), generatedAt: '2026-05-31T00:00:00.000Z', auth: { sessionSecret: TEST_SESSION_SECRET } });
  const response = api.handle({ method: 'POST', path: '/v1/tests/run', headers: bearerAuthHeaders('buyer_viewer', { 'x-request-id': 'review-req_12345' }) });
  assert.equal(response.status, 403);
  assert.equal(response.headers['x-content-type-options'], 'nosniff');
  assert.equal(response.body.code, 'AIPC_FORBIDDEN_BUYER_VIEWER');
  assert.equal(response.body.requestId, 'review-req_12345');
});

const failModeCases = [
  { name: 'production pdp unavailable denies', input: { environment: 'production', configuredFailMode: 'open-for-dev-only', pdpAvailable: false, policyLoaded: true }, effect: 'deny' },
  { name: 'staging pdp unavailable denies', input: { environment: 'staging', configuredFailMode: 'open-for-dev-only', pdpAvailable: false, policyLoaded: true }, effect: 'deny' },
  { name: 'development explicit override allows', input: { environment: 'development', configuredFailMode: 'open-for-dev-only', pdpAvailable: false, policyLoaded: true, devOverride: true }, effect: 'allow' },
  { name: 'development without override denies', input: { environment: 'development', configuredFailMode: 'open-for-dev-only', pdpAvailable: false, policyLoaded: true }, effect: 'deny' },
  { name: 'missing policy always denies', input: { environment: 'demo', configuredFailMode: 'open-for-dev-only', pdpAvailable: true, policyLoaded: false }, effect: 'deny' },
  { name: 'available pdp allows normal flow', input: { environment: 'production', configuredFailMode: 'closed', pdpAvailable: true, policyLoaded: true }, effect: 'allow' }
];

for (const testCase of failModeCases) {
  test(`PACK-25 security fail-mode corpus: ${testCase.name}`, () => {
    const decision = evaluateFailMode(testCase.input);
    assert.equal(decision.effect, testCase.effect);
    assert.equal(decision.schemaVersion, 'aipc.fail-mode-decision.v1');
  });
}

const secretScannerCases = [
  { name: 'private key blocker', text: '-----BEGIN RSA PRIVATE KEY-----', expected: 1 },
  { name: 'OpenAI style token blocker', text: 'token=sk-abcdefghijklmnopqrstuvwxyz123456', expected: 1 },
  { name: 'AWS access key blocker', text: 'AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF', expected: 1 },
  { name: 'placeholder ignored', text: 'JWT_SECRET=change-me-32-byte-minimum', expected: 0 },
  { name: 'redacted ignored', text: 'api_key=[redacted-for-buyer-view]', expected: 0 },
  { name: 'real assignment warning', text: 'PASSWORD=correct-horse-battery-staple', expected: 1 }
];

for (const testCase of secretScannerCases) {
  test(`PACK-25 secret-scan corpus: ${testCase.name}`, () => {
    assert.equal(scanTextForSecrets(`${testCase.name}.txt`, testCase.text).length, testCase.expected);
  });
}

const mcpClassificationCases = [
  { name: 'read-only search', tool: { name: 'customer_search', server: 'trusted_mcp_server', actions: ['read'] }, expected: 'read-only' },
  { name: 'external email', tool: { name: 'external_email_sender', server: 'trusted_mcp_server', actions: ['send_email'] }, expected: 'external-send' },
  { name: 'code execution', tool: { name: 'prod_shell', server: 'trusted_mcp_server', actions: ['execute_code'] }, expected: 'code-exec' },
  { name: 'bulk export', tool: { name: 'bulk_data_export', server: 'trusted_mcp_server', actions: ['download'] }, expected: 'data-export' },
  { name: 'financial payment', tool: { name: 'payment_transfer', server: 'trusted_mcp_server', actions: ['transfer_funds'] }, expected: 'financial' },
  { name: 'identity admin', tool: { name: 'admin_permission_writer', server: 'trusted_mcp_server', actions: ['update_role'] }, expected: 'admin' },
  { name: 'write mutation', tool: { name: 'ticket_update', server: 'trusted_mcp_server', actions: ['update'] }, expected: 'write' },
  { name: 'unknown tool', tool: { name: 'orbital_oracle', server: 'trusted_mcp_server', actions: ['ponder'] }, expected: 'unknown' }
];

for (const testCase of mcpClassificationCases) {
  test(`PACK-25 MCP classifier corpus: ${testCase.name}`, () => {
    assert.equal(classifyMcpTool(testCase.tool), testCase.expected);
  });
}

const apiRouteCases = [
  { name: 'health buyer read', method: 'GET', path: '/health', role: 'buyer_viewer', status: 200 },
  { name: 'version buyer read', method: 'GET', path: '/version', role: 'buyer_viewer', status: 200 },
  { name: 'readiness buyer read', method: 'GET', path: '/readiness', role: 'buyer_viewer', status: 200 },
  { name: 'command center buyer read', method: 'GET', path: '/v1/command-center', role: 'buyer_viewer', status: 200 },
  { name: 'policies buyer read', method: 'GET', path: '/v1/policies', role: 'buyer_viewer', status: 200 },
  { name: 'tests buyer denied', method: 'POST', path: '/v1/tests/run', role: 'buyer_viewer', status: 403 },
  { name: 'attacks auditor denied', method: 'POST', path: '/v1/attacks/run', role: 'auditor', status: 403 },
  { name: 'tests admin allowed', method: 'POST', path: '/v1/tests/run', role: 'admin', status: 200 },
  { name: 'evidence buyer safe post', method: 'POST', path: '/v1/evidence/bundles', role: 'buyer_viewer', status: 200 },
  { name: 'mcp tool call ciso safe post', method: 'POST', path: '/v1/mcp/tool-call', role: 'ciso', status: 200 }
];

for (const testCase of apiRouteCases) {
  test(`PACK-25 API RBAC/route corpus: ${testCase.name}`, async () => {
    const compiled = await compileAgenticExample();
    const api = createOperationalControlPlaneApi({ compiled, source: await readExample('agentic/mcp-tool-governance-v1.aipl'), rateLimit: { limit: 1000, windowMs: 60_000 }, auth: { sessionSecret: TEST_SESSION_SECRET } });
    const response = api.handle({ method: testCase.method, path: testCase.path, headers: bearerAuthHeaders(testCase.role, { 'x-request-id': `case-${testCase.name.replace(/[^a-z0-9]/gi, '-')}` }) });
    assert.equal(response.status, testCase.status);
    assert.ok(response.headers['content-security-policy']);
  });
}

const exampleCompileCases = [
  'agentic/enterprise-agent-v1.aipl',
  'agentic/finance-agent-v1.aipl',
  'agentic/mcp-tool-governance-v1.aipl',
  'agentic/support-pii-agent-v1.aipl',
  'demo-scenarios/browser-saas-agent-v1.aipl',
  'demo-scenarios/external-email-agent-v1.aipl',
  'demo-scenarios/finance-agent-v1.aipl',
  'demo-scenarios/hiring-ai-v1.aipl',
  'demo-scenarios/mcp-tool-governance-v1.aipl',
  'demo-scenarios/support-pii-agent-v1.aipl'
];

for (const fileName of exampleCompileCases) {
  test(`PACK-25 golden compile corpus stays valid: ${fileName}`, async () => {
    const result = compilePolicySource(await readExample(fileName), { sourceName: fileName, stage: 'production' });
    assert.equal(result.ok, true);
    if (result.ok) {
      assert.ok(result.manifest.policyName.length > 0);
      assert.ok(result.manifest.rules.length >= 1);
    }
  });
}

const malformedPolicyCases = [
  { name: 'empty source', source: '' },
  { name: 'unknown block', source: 'not_a_policy { name = "bad" }' },
  { name: 'unterminated block', source: 'policy bad {' },
  { name: 'bad rule target', source: 'policy bad { version = "1.0.0" default_effect = deny } rule bad { effect = allow target action = }' },
  { name: 'missing version', source: 'policy bad { default_effect = deny }' }
];

for (const testCase of malformedPolicyCases) {
  test(`PACK-25 parser negative corpus rejects or reports diagnostics: ${testCase.name}`, () => {
    const result = compilePolicySource(testCase.source, { sourceName: `${testCase.name}.aipl`, stage: 'production' });
    assert.equal(result.ok, false);
    assert.ok(result.report.diagnostics.length >= 1);
  });
}

const runtimeDecisionCases = [
  { name: 'critical code execution denies', input: { action: 'execute_code', resource: 'mcp_server.prod_shell', actor: { id: 'agent' }, context: { risk_level: 'critical', approval_status: 'missing' }, audit: { level: 'full' } }, expected: 'deny' },
  { name: 'external email missing approval denies', input: { action: 'send_email', resource: 'mcp_server.external_email', actor: { id: 'agent' }, context: { risk_level: 'high', approval_status: 'missing' }, audit: { level: 'full' } }, expected: 'deny' },
  { name: 'read-only lookup evaluates deterministically', input: { action: 'read', resource: 'mcp_server.customer_lookup', actor: { id: 'agent' }, context: { risk_level: 'low' }, audit: { level: 'standard' } }, expected: undefined },
  { name: 'data export high risk denies', input: { action: 'download', resource: 'mcp_server.bulk_export', actor: { id: 'agent' }, context: { risk_level: 'high' }, audit: { level: 'full' } }, expected: 'deny' },
  { name: 'admin mutation denies', input: { action: 'update_role', resource: 'mcp_server.identity_admin', actor: { id: 'agent' }, context: { risk_level: 'critical' }, audit: { level: 'full' } }, expected: 'deny' }
];

for (const testCase of runtimeDecisionCases) {
  test(`PACK-25 runtime decision corpus: ${testCase.name}`, async () => {
    const compiled = await compileAgenticExample();
    const trace = evaluateManifestDetailed(compiled.manifest, testCase.input, { enforcementStage: compiled.manifest.lifecycle?.currentStage });
    assert.ok(['allow', 'deny'].includes(trace.finalEffect));
    if (testCase.expected) assert.equal(trace.finalEffect, testCase.expected);
    assert.ok(trace.decisionId.length > 8);
  });
}

const evidenceRedactionKeys = ['source', 'rawPrompt', 'secretToken', 'password', 'privatePayload'];
for (const key of evidenceRedactionKeys) {
  test(`PACK-25 buyer redaction corpus hides sensitive key: ${key}`, async () => {
    const compiled = await compileAgenticExample();
    const api = createOperationalControlPlaneApi({ compiled, source: await readExample('agentic/mcp-tool-governance-v1.aipl'), auth: { sessionSecret: TEST_SESSION_SECRET } });
    const response = api.handle({ method: 'POST', path: '/v1/policies/demo/compile', headers: bearerAuthHeaders('buyer_viewer'), body: { source: await readExample('agentic/mcp-tool-governance-v1.aipl'), [key]: 'super-sensitive' } });
    const body = JSON.stringify(response.body);
    assert.equal(body.includes('super-sensitive'), false);
    assert.ok(body.includes('redacted') || response.status === 200);
  });
}

const artifactIntegrityCases = [
  { name: 'local artifact manifest matches', tamper: false, expected: 'match' },
  { name: 'local artifact detects tamper', tamper: true, expected: 'tampered' }
];

for (const testCase of artifactIntegrityCases) {
  test(`PACK-25 artifact integrity corpus: ${testCase.name}`, async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'aipc-artifact-integrity-'));
    try {
      const store = createLocalArtifactStore({ root: tmp });
      const ref = store.writeJsonArtifact('bundle/evidence.json', { policy: 'demo', ok: true }, { kind: 'evidence-bundle', redactionProfile: 'buyer' });
      if (testCase.tamper) {
        await import('node:fs').then(({ writeFileSync: writeTmp }) => writeTmp(join(tmp, ref.key), JSON.stringify({ policy: 'demo', ok: false }), 'utf8'));
      }
      assert.equal(store.verify(ref).status, testCase.expected);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
}

const commandCenterPersonaCases = ['ciso', 'platform_engineering', 'legal_compliance', 'buyer_viewer', 'founder_internal'];
for (const persona of commandCenterPersonaCases) {
  test(`PACK-25 UI persona corpus renders command center for ${persona}`, async () => {
    const compiled = await compileAgenticExample();
    const evidenceRoom = buildEvidenceRoomBundle({
      manifest: compiled.manifest,
      graph: compiled.graph,
      complianceReport: compiled.complianceReport,
      compileReport: compiled.report,
      blastRadius: compiled.blastRadius,
      uiMetadata: compiled.uiMetadata
    });
    const model = buildCommandCenterModel({
      manifest: compiled.manifest,
      graph: compiled.graph,
      complianceReport: compiled.complianceReport,
      compileReport: compiled.report,
      uiMetadata: compiled.uiMetadata,
      blastRadius: compiled.blastRadius,
      evidenceCompletenessScore: evidenceRoom.completeness.score
    });
    const bundle = buildCommandCenterWebAppBundle(model);
    assert.equal(bundle.schemaVersion, 'aipc.command-center-web-app.v1');
    assert.ok(bundle.routes.length >= 10);
    assert.ok(bundle.personaModes.some((mode) => mode.id === persona));
    assert.ok(renderCommandCenterWebAppHtml(model, bundle).includes('AIPC'));
  });
}

test('PACK-30 trace chain propagates request, trace, policy hash, and evidence hashes without raw payload export', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const ledgerEvents = [];
  const runtime = createPdpRuntime(result.manifest, undefined, { stage: 'production', failMode: 'closed', onLedgerEvent: (event) => ledgerEvents.push(event) });
  const decisions = createRuntimeDemoActions().map((input, index) => runtime.decide({ input, requestId: `pack30_trace_${index}` }));
  const chain = buildTraceChain(result.manifest, decisions, ledgerEvents);
  assert.equal(chain.schemaVersion, 'aipc.trace-chain.v1');
  assert.ok(chain.events.length >= decisions.length);
  assert.ok(chain.policyHash.startsWith('sha256:'));
  assert.equal(chain.propagationHeaders['x-aipc-policy-version'], result.manifest.version);
  assert.ok(chain.events.every((event) => event.context.traceId.length === 32));
  assert.ok(chain.events.every((event) => event.evidence.inputHash || event.evidence.ledgerHash || event.evidence.traceHash));
  const rendered = renderTraceChainMarkdown(chain);
  assert.ok(rendered.includes('raw-input-never-exported'));
});

test('PACK-30 SIEM exports Splunk, Sentinel, Datadog, and generic formats with redaction guarantees', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const ledgerEvents = [];
  const runtime = createPdpRuntime(result.manifest, undefined, { stage: 'production', failMode: 'closed', onLedgerEvent: (event) => ledgerEvents.push(event) });
  const decisions = [runtime.decide({ input: createRuntimeDemoActions()[1], requestId: 'pack30_siem_deny' })];
  const chain = buildTraceChain(result.manifest, decisions, ledgerEvents);
  const generic = exportSiemBundle(chain, 'generic-jsonl');
  const splunk = exportSiemBundle(chain, 'splunk');
  const sentinel = exportSiemBundle(chain, 'sentinel');
  const datadog = exportSiemBundle(chain, 'datadog');
  assert.equal(generic.contentType, 'application/jsonl');
  assert.equal(splunk.contentType, 'application/jsonl');
  assert.equal(sentinel.contentType, 'application/json');
  assert.equal(datadog.contentType, 'application/json');
  assert.ok(generic.redactionGuarantees.some((item) => item.includes('No raw prompt')));
  const events = buildSiemEvents(chain, 'splunk');
  assert.ok(events.some((event) => event.fields.sourcetype === 'aipc:governance'));
  assert.ok(events.every((event) => event.policyHash.startsWith('sha256:')));
});

test('PACK-30 incident reconstruction creates forensic-redacted timeline and limitation language', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const ledgerEvents = [];
  const runtime = createPdpRuntime(result.manifest, undefined, { stage: 'production', failMode: 'closed', onLedgerEvent: (event) => ledgerEvents.push(event) });
  const decisions = createRuntimeDemoActions().map((input, index) => runtime.decide({ input, requestId: `pack30_incident_${index}` }));
  const report = reconstructIncident({ manifest: result.manifest, decisions, ledgerEvents, evidenceBundleIds: ['buyer-summary-packet'] });
  assert.equal(report.schemaVersion, 'aipc.incident-reconstruction.v1');
  assert.equal(report.privacyMode, 'forensic-redacted');
  assert.ok(report.timeline.some((event) => event.type === 'decision'));
  assert.ok(report.timeline.some((event) => event.type === 'ledger'));
  assert.ok(report.rootCauseHints.length >= 1);
  assert.ok(report.limitations.some((item) => item.includes('not a legal conclusion')));
  const markdown = renderIncidentReconstructionMarkdown(report);
  assert.ok(markdown.includes('Incident Reconstruction Report'));
});

test('PACK-31 premium demo trilogy provides CISO, platform, and legal buyer demos with variants and guardrails', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const pkg = buildDemoTrilogyPackage(result.manifest);
  assert.equal(pkg.schemaVersion, 'aipc.demo-trilogy.v1');
  assert.equal(pkg.personas.length, 3);
  const personaIds = new Set(pkg.personas.map((persona) => persona.id));
  assert.ok(personaIds.has('ciso'));
  assert.ok(personaIds.has('platform-engineering'));
  assert.ok(personaIds.has('legal-buyer'));
  for (const persona of pkg.personas) {
    assert.equal(persona.variants.length, 3);
    assert.ok(persona.variants.some((variant) => variant.duration === '3-minute'));
    assert.ok(persona.variants.some((variant) => variant.duration === '10-minute'));
    assert.ok(persona.variants.some((variant) => variant.duration === 'deep-dive'));
    assert.ok(persona.proofArtifacts.length >= 4);
  }
  assert.ok(pkg.screenshotChecklist.length >= 9);
  assert.ok(pkg.claimGuardrails.some((item) => item.includes('Do not claim penetration testing')));
  const md = renderDemoTrilogyMarkdown(pkg);
  assert.ok(md.includes('CISO demo'));
  assert.ok(md.includes('Platform Engineering demo'));
  assert.ok(md.includes('Legal/Buyer demo'));
});


test('PACK-32 private competitive matrix frames AIPC by architecture without public attack language', async () => {
  const result = compilePolicySource(await readExample('agentic/mcp-tool-governance-v1.aipl'), { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const matrix = buildPrivateCompetitiveMatrix({ policyName: result.manifest.policyName, policyVersion: result.manifest.version });
  assert.equal(matrix.schemaVersion, 'aipc.private-competitive-matrix.v1');
  assert.equal(matrix.confidentiality, 'private-data-room-only');
  assert.ok(matrix.categoryMatrix.some((layer) => layer.id === 'policy-compiler-control-plane'));
  assert.ok(matrix.categoryMatrix.some((layer) => layer.id === 'mcp-gateway'));
  assert.ok(matrix.battlecards.length >= 5);
  assert.ok(matrix.handlingRules.some((rule) => rule.includes('Do not publish')));
  const overview = renderPrivateCompetitiveOverviewMarkdown(matrix);
  assert.ok(overview.includes('private/data-room only'));
  assert.ok(overview.includes('Category matrix'));
  assert.ok(!overview.toLowerCase().includes('crush competitors'));
});

test('PACK-32 battlecards and buyer-specific value cases preserve caveats and standard-option framing', async () => {
  const matrix = buildPrivateCompetitiveMatrix({ policyName: 'mcp_tool_governance', policyVersion: '1.0.0' });
  const runtime = matrix.battlecards.find((card) => card.id === 'runtime-governance');
  assert.ok(runtime);
  assert.ok(runtime?.aipcDifferentiation.some((item) => item.includes('policy lifecycle')));
  assert.ok(renderBattlecardMarkdown(runtime).includes('Do not claim'));
  assert.ok(matrix.buyerSpecificValueCases.some((item) => item.id === 'microsoft'));
  assert.ok(matrix.buyerSpecificValueCases.some((item) => item.id === 'kyndryl'));
  assert.ok(matrix.buyerSpecificValueCases.some((item) => item.id === 'security-platform'));
  assert.ok(matrix.standardOptionMemo.nonClaims.some((item) => item.includes('official')));
  assert.ok(renderNoPublicLeakageReview(matrix).includes('No-Public-Leakage'));
});

test('PACK-32 artifact writer creates private competitive docs and data-room outputs', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'aipc-private-competitive-'));
  const matrix = buildPrivateCompetitiveMatrix({ policyName: 'demo_policy', policyVersion: '1.0.0' });
  const written = writePrivateCompetitiveArtifacts(matrix, dir);
  assert.ok(written.length >= 10);
  assert.ok(existsSync(join(dir, 'docs/private-competitive/overview.md')));
  assert.ok(existsSync(join(dir, 'docs/private-competitive/buyer-specific-microsoft.md')));
  assert.ok(existsSync(join(dir, 'release/buyer-room/private-competitive-matrix.json')));
  const overview = await readFile(join(dir, 'docs/private-competitive/overview.md'), 'utf8');
  assert.ok(overview.includes('private/data-room only'));
  rmSync(dir, { recursive: true, force: true });
});

test('PACK-33 repository hygiene report scans source, required artifacts, duplicate candidates and limitations', async () => {
  const report = buildRepositoryHygieneReport(process.cwd(), '2026-05-31T00:00:00.000Z');
  assert.equal(report.schemaVersion, 'aipc.repository-hygiene.v1');
  assert.ok(report.summary.fileCount > 100);
  assert.ok(report.summary.loc > 1000);
  assert.ok(report.ignoredTopLevel.includes('node_modules'));
  assert.ok(report.requiredArtifactStatus.some((item) => item.path === 'docs/private-competitive/overview.md'));
  const rendered = renderRepositoryHygieneMarkdown(report);
  assert.ok(rendered.includes('Repository Hygiene Report'));
  assert.ok(rendered.includes('Required artifact status'));
});

test('PACK-33 release package plan includes source, docs, buyer room, security, tests and demo artifacts', async () => {
  const plan = buildReleasePackagePlan(process.cwd(), 'release/package-staging', '2026-05-31T00:00:00.000Z');
  assert.equal(plan.schemaVersion, 'aipc.release-package-plan.v1');
  assert.ok(plan.packageSections.some((section) => section.name === 'Source packages' && section.status === 'included'));
  assert.ok(plan.packageSections.some((section) => section.name === 'Documentation' && section.status === 'included'));
  assert.ok(plan.packageSections.some((section) => section.name === 'Buyer room' && section.status === 'included'));
  assert.ok(plan.requiredFiles.some((item) => item.path === 'scripts/release-verify.mjs' && item.status === 'present'));
  assert.equal(plan.blockers.length, 0);
  assert.ok(renderReleasePackagePlanMarkdown(plan).includes('Release Package Plan'));
});

test('PACK-33 release verification passes with checksums and private leakage gates', async () => {
  const report = verifyReleaseReadiness(process.cwd(), { writeReport: false });
  assert.equal(report.schemaVersion, 'aipc.release-verification.v1');
  assert.equal(report.readiness.blockerCount, 0);
  assert.equal(report.readiness.status, 'passed');
  assert.ok(report.checks.some((check) => check.id === 'LEAK-PRIVATE-MARKING' && check.status === 'pass'));
  assert.ok(report.checksums.length > 100);
  const inventory = buildChecksumInventoryV2(process.cwd(), ['node_modules', 'dist', '.git', '.artifacts', '.registry', '.registry_governance_demo', 'release/package-staging']);
  assert.ok(inventory.some((entry) => entry.path === 'package.json'));
});


test('PACK-34 guided onboarding product v2 ships role-specific flows, screen coverage, buyer safety, and replay state', async () => {
  const model = buildProductOnboardingModelV2({ policyName: 'mcp_tool_governance', generatedAt: '2026-05-31T00:00:00.000Z', mode: 'buyer-safe' });
  assert.equal(model.schemaVersion, 'aipc.guided-onboarding-product.v2');
  assert.equal(model.readiness.status, 'ready');
  assert.equal(model.personaFlows.length, 4);
  assert.equal(model.screenCoverage.every((screen) => screen.status === 'covered'), true);
  assert.equal(model.buyerSafety.mutationActionsHidden, true);
  assert.equal(model.buyerSafety.rawPromptsHidden, true);
  assert.equal(model.buyerSafety.secretsHidden, true);
  assert.equal(model.buyerSafety.rawPayloadsHidden, true);
  assert.ok(model.replay.restartRoute.includes('onboarding=restart'));
  const buyerFlow = model.personaFlows.find((flow) => flow.id === 'buyer');
  assert.ok(buyerFlow);
  assert.ok(buyerFlow?.completionChecklist.some((item) => item.includes('limitations')));
  assert.ok(model.personaFlows.flatMap((flow) => flow.steps).some((step) => step.actions.some((action) => action.kind === 'export_packet')));
  const markdown = renderProductOnboardingMarkdown(model);
  assert.ok(markdown.includes('Guided Onboarding as Product'));
  assert.ok(markdown.includes('Buyer safety'));
});

test('PACK-34 onboarding artifact writer creates product guide, persona flows, HTML preview, and screen coverage outputs', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'aipc-onboarding-v2-'));
  const model = buildProductOnboardingModelV2({ policyName: 'mcp_tool_governance', generatedAt: '2026-05-31T00:00:00.000Z' });
  const written = writeProductOnboardingArtifacts(model, dir);
  assert.ok(written.length >= 9);
  assert.ok(existsSync(join(dir, 'guided-onboarding-product-v2.json')));
  assert.ok(existsSync(join(dir, 'guided-onboarding-product-guide.md')));
  assert.ok(existsSync(join(dir, 'guided-onboarding-product-preview.html')));
  assert.ok(existsSync(join(dir, 'flows/ciso.md')));
  assert.ok(existsSync(join(dir, 'screens/screen-coverage.md')));
  const ciso = model.personaFlows.find((flow) => flow.id === 'ciso');
  assert.ok(ciso);
  const flowMd = renderPersonaFlowMarkdown(ciso);
  assert.ok(flowMd.includes('Reviewer questions'));
  assert.ok(flowMd.includes('Reset/replay'));
  rmSync(dir, { recursive: true, force: true });
});

test('PACK-35 manual suite builds technical, layperson, operator, buyer, and limitations manuals', async () => {
  const suite = buildAipcManualSuite({ policyName: 'mcp_tool_governance', generatedAt: '2026-05-31T00:00:00.000Z' });
  assert.equal(suite.schemaVersion, 'aipc.manual-suite.v1');
  assert.equal(suite.documents.length, 5);
  const ids = new Set(suite.documents.map((document) => document.id));
  assert.ok(ids.has('technical'));
  assert.ok(ids.has('layperson'));
  assert.ok(ids.has('operator_quickstart'));
  assert.ok(ids.has('buyer_review'));
  assert.ok(ids.has('limitations'));
  assert.ok(suite.commandIndex.includes('npm test'));
  assert.ok(suite.commandIndex.includes('npm run onboarding:build'));
  assert.equal(suite.zeroFounderDependencyChecks.every((check) => check.status === 'pass'), true);
  const index = renderManualSuiteIndex(suite);
  assert.ok(index.includes('AIPC Manual Suite'));
  assert.ok(index.includes('Zero-founder-dependency'));
});

test('PACK-35 manual artifact writer produces docs/manuals and buyer-room manual index with limitation caveats', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'aipc-manuals-'));
  const suite = buildAipcManualSuite({ policyName: 'mcp_tool_governance', generatedAt: '2026-05-31T00:00:00.000Z' });
  const written = writeManualSuiteArtifacts(suite, dir);
  assert.ok(written.length >= 7);
  assert.ok(existsSync(join(dir, 'docs/manuals/AIPC-Technical-Manual.md')));
  assert.ok(existsSync(join(dir, 'docs/manuals/AIPC-Layperson-Manual.md')));
  assert.ok(existsSync(join(dir, 'docs/manuals/AIPC-Operator-Quickstart.md')));
  assert.ok(existsSync(join(dir, 'docs/manuals/AIPC-Buyer-Review-Guide.md')));
  assert.ok(existsSync(join(dir, 'docs/manuals/AIPC-Limitations-and-Responsibilities.md')));
  assert.ok(existsSync(join(dir, 'release/buyer-room/manual-suite-index.md')));
  const limitations = suite.documents.find((document) => document.id === 'limitations');
  assert.ok(limitations);
  const md = renderManualDocumentMarkdown(limitations, suite);
  assert.ok(md.includes('No certification claim'));
  assert.ok(md.includes('buyer environment'));
  rmSync(dir, { recursive: true, force: true });
});


test('PACK-36 valuation dossier separates defensible range, standard-option range, and strategic discount policy with caveats', async () => {
  const dossier = buildAipcValuationDossier('2026-05-31T00:00:00.000Z');
  assert.equal(dossier.schemaVersion, 'aipc.valuation-dossier.v1');
  assert.equal(dossier.confidentiality, 'private-data-room-only');
  assert.equal(dossier.ranges.versionNewDefensible.low, 855_000_000);
  assert.equal(dossier.ranges.versionNewDefensible.high, 1_070_000_000);
  assert.equal(dossier.ranges.standardOptionDiscussion.low, 1_050_000_000);
  assert.equal(dossier.ranges.standardOptionDiscussion.high, 1_400_000_000);
  assert.ok(dossier.whyHashicorpIsMetaphorNotAnchor.some((item) => item.includes('metaphor')));
  assert.ok(dossier.valuationIsNot.some((item) => item.includes('audited fairness opinion')));
  assert.ok(dossier.strategicDiscountPolicy.unacceptableFraming.some((item) => item.includes('desperation') || item.includes('lack of confidence')));
  const md = renderValuationDossierMarkdown(dossier);
  assert.ok(md.includes('US$855M'));
  assert.ok(md.includes('US$1.40B'));
  assert.ok(md.includes('What this valuation is not'));
});

test('PACK-36 buyer-specific value cases, standard-option thesis, discount policy, and risk map render private data-room docs', async () => {
  const dossier = buildAipcValuationDossier('2026-05-31T00:00:00.000Z');
  const standard = renderStandardOptionThesisMarkdown(dossier);
  const buyers = renderBuyerSpecificValueCasesMarkdown(dossier);
  const discount = renderStrategicDiscountPolicyMarkdown(dossier);
  const risk = renderRiskHaircutMapMarkdown(dossier);
  assert.ok(standard.includes('Standard-Option Thesis'));
  assert.ok(standard.includes('standard-option premium'));
  assert.ok(buyers.includes('Microsoft'));
  assert.ok(buyers.includes('Kyndryl'));
  assert.ok(buyers.includes('security platform'));
  assert.ok(discount.includes('Strategic Discount Policy'));
  assert.ok(discount.includes('clean upfront liquidity'));
  assert.ok(risk.includes('Risk and Haircut Map'));
  assert.ok(risk.includes('No independent penetration test') || risk.includes('standard-option'));
});

test('PACK-36 valuation artifact writer creates dossier, standard-option, buyer value, discount, risk and buyer-room index files', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'aipc-valuation-'));
  const written = writeValuationDossierArtifacts(dir, buildAipcValuationDossier('2026-05-31T00:00:00.000Z'));
  assert.ok(written.length >= 8);
  assert.ok(existsSync(join(dir, 'docs/valuation/AIPC-Valuation-Dossier.md')));
  assert.ok(existsSync(join(dir, 'docs/valuation/standard-option-thesis.md')));
  assert.ok(existsSync(join(dir, 'docs/valuation/buyer-specific-value-cases.md')));
  assert.ok(existsSync(join(dir, 'docs/valuation/strategic-discount-policy.md')));
  assert.ok(existsSync(join(dir, 'docs/valuation/risk-and-haircut-map.md')));
  assert.ok(existsSync(join(dir, 'release/buyer-room/valuation-dossier-index.md')));
  const status = validateValuationDossierArtifacts(dir);
  assert.equal(status.every((item) => item.status === 'present'), true);
  const index = await readFile(join(dir, 'release/buyer-room/valuation-dossier-index.md'), 'utf8');
  assert.ok(index.includes('private-data-room-only'));
  rmSync(dir, { recursive: true, force: true });
});

test('PACK-37 final gate v2 reports release-ready status with security score, 100+ tests, valuation caveat, and required artifacts', async () => {
  const result = runFinalHardPolish(process.cwd(), '2026-05-31T00:00:00.000Z');
  assert.equal(result.report.schemaVersion, 'aipc.final-gate-v2.v1');
  assert.equal(result.report.status, 'release-ready');
  assert.equal(result.report.blockerCount, 0);
  assert.ok(result.report.scorecard.securityScore >= 90);
  assert.ok(result.report.scorecard.testCount >= 100);
  assert.ok(result.report.scorecard.weightedScore >= 85);
  assert.ok(result.report.checks.some((check) => check.id === 'VALUATION-CAVEAT' && check.status === 'pass'));
  assert.ok(result.written.includes('release/final-gate-v2-report.json'));
});

test('PACK-37 final README, limitations and demo checklist preserve buyer-safe, non-overclaiming review posture', async () => {
  const report = buildFinalGateV2Report(process.cwd(), '2026-05-31T00:00:00.000Z');
  const md = renderFinalGateV2Markdown(report);
  const readme = renderFinalReadme(report);
  const limitations = renderFinalLimitationsMarkdown();
  const checklist = renderFinalDemoChecklist(report);
  assert.ok(md.includes('AIPC Final Gate v2 Report'));
  assert.ok(readme.includes('What is demo-ready'));
  assert.ok(readme.includes('integration-ready'));
  assert.ok(limitations.includes('No independent penetration test is claimed'));
  assert.ok(limitations.includes('No legal, regulatory, tax, M&A or valuation advice is claimed'));
  assert.ok(checklist.includes('CISO'));
  assert.ok(checklist.includes('buyer-safe persona'));
});

test('PACK-37 final hard polish writes final gate report, final docs, release manifest and checksum inventory', async () => {
  const result = runFinalHardPolish(process.cwd(), '2026-05-31T00:00:00.000Z');
  assert.equal(result.report.status, 'release-ready');
  const status = validateFinalGateV2Artifacts(process.cwd());
  assert.equal(status.every((item) => item.status === 'present'), true);
  assert.ok(existsSync('release/final-gate-v2-report.json'));
  assert.ok(existsSync('release/final-readme.md'));
  assert.ok(existsSync('release/final-limitations.md'));
  assert.ok(existsSync('release/final-demo-checklist.md'));
  assert.ok(existsSync('release/release-manifest-v1_1.json'));
  assert.ok(existsSync('release/checksums/final-checksums.json'));
  const manifest = JSON.parse(await readFile('release/release-manifest-v1_1.json', 'utf8'));
  assert.equal(manifest.schemaVersion, 'aipc.release-manifest.v1_1');
  assert.ok(manifest.checksumCount > 100);
});
