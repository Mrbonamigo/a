import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { emitRego } from '../dist/packages/rego-emitter/src/index.js';
import { evaluateManifestDetailed } from '../dist/packages/runtime-js/src/index.js';
import { compareOrderedEnumStrict, getDataClassificationRank, getRiskLevelRank } from '../dist/packages/policy-semantics/src/index.js';
import {
  computeApprovalPayloadSha256,
  redactSensitiveData,
  signApprovalToken,
  verifyApprovalTokens
} from '../dist/packages/security/src/index.js';
import { createPdpRuntime, PdpContractError } from '../dist/packages/pdp/src/index.js';
import { createExpressStylePolicyMiddleware, createPolicyEngine, loadPolicyArtifactFromRegistry } from '../dist/packages/integration-sdk/src/index.js';
import { registerCompiledPolicy, readIndex } from '../dist/packages/registry/src/index.js';
import { evaluateMcpToolCall } from '../dist/packages/mcp-gateway/src/index.js';
import { buildDecisionTraceEvent, redactObject, redactRuntimeInput } from '../dist/packages/otel-adapter/src/index.js';
import { buildSiemEvent } from '../dist/packages/siem-export/src/index.js';
import { buildGatewayActivityRecord } from '../dist/apps/mcp-gateway/src/ledger-events.js';
import { createOperationalControlPlaneApi } from '../dist/apps/api/src/control-plane-api.js';
import { signApiBearerToken } from '../dist/apps/api/src/middleware/auth.js';
import { startServer } from '../dist/apps/cli/src/index.js';
import { evaluateKubernetesAdmissionReviewWithPdp } from '../dist/packages/k8s-admission/src/server.js';
import { recordDecisionToLedger } from '../dist/packages/accountability-ledger/src/index.js';
import {
  AIPC_LEDGER_SIGNING_KEY_REQUIRED,
  buildLedgerV2Export,
  buildLedgerV2Verification,
  buildSignedEvent,
  verifySignedEvent
} from '../dist/packages/ledger-v2/src/index.js';

const APPROVAL_SECRET = 'aipc-approval-signing-secret-32-bytes-min-2026';
const SESSION_SECRET = 'aipc-session-signing-secret-32-bytes-min-2026';
const LEDGER_KEY = 'aipc-ledger-hmac-signing-key-32-bytes-min-2026';
const NOW = 1_800_000_000;

function extractJsonMapLiteral(rego, mapName) {
  const regex = new RegExp(`${mapName}\\s*:=\\s*(\\{[^}]+\\})`);
  const match = rego.match(regex);
  assert.ok(match, `Expected ${mapName} map in generated Rego`);
  return JSON.parse(match[1]);
}

function httpRequest(url, { method = 'GET', headers = {}, body } = {}) {
  return fetch(url, {
    method,
    headers,
    body
  }).then(async (res) => ({
    status: res.status,
    text: await res.text()
  }));
}

// 1. Fail-closed risk & data classification + TS <-> Rego parity
test('AUDIT-1: invalid, uppercase, whitespace, and missing risk/classification fail closed in TS and generated Rego with numeric parity', () => {
  const policy = `policy "risk_guard" {
  version = "1.0.0"
  default = "deny"

  rule "allow_low_risk_internal_read" {
    effect = "allow"
    target {
      actions = ["read_data"]
      resources = ["customer_db"]
    }
    when = all(
      lte(context.risk_level, "low"),
      lte(data.classification, "internal")
    )
    require = [max_risk("low")]
    reason = "Allow low-risk public/internal reads."
  }
}`;
  const compiled = compilePolicySource(policy, { sourceName: 'risk-guard.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const rego = emitRego(compiled.manifest);
  const regoRiskRank = extractJsonMapLiteral(rego, 'risk_rank');
  const regoClassRank = extractJsonMapLiteral(rego, 'classification_rank');

  // Assert exact numeric rank maps & zero string alphabetical comparisons on classification/risk
  assert.deepEqual(regoRiskRank, { low: 1, medium: 2, high: 3, critical: 4 });
  assert.deepEqual(regoClassRank, { public: 1, internal: 2, confidential: 3, restricted: 4, pii: 4, secret: 5 });
  assert.ok(rego.includes('classification_rank[input.data.classification] <= classification_rank["internal"]'));
  assert.ok(rego.includes('risk_rank[input.context.risk_level] <= risk_rank["low"]'));
  assert.equal(/input\.data\.classification\s*<=\s*"internal"/.test(rego), false);

  const evalRegoEquivalent = (riskLevel, classification) => {
    const r = typeof riskLevel === 'string' && Object.prototype.hasOwnProperty.call(regoRiskRank, riskLevel)
      ? regoRiskRank[riskLevel]
      : undefined;
    const c = typeof classification === 'string' && Object.prototype.hasOwnProperty.call(regoClassRank, classification)
      ? regoClassRank[classification]
      : undefined;
    return r !== undefined && c !== undefined && r <= regoRiskRank.low && c <= regoClassRank.internal ? 'allow' : 'deny';
  };

  const vectors = [
    { risk: 'low', cls: 'public', expected: 'allow' },
    { risk: 'low', cls: 'internal', expected: 'allow' },
    { risk: 'low', cls: 'secret', expected: 'deny' },
    { risk: 'CRITICAL', cls: 'internal', expected: 'deny' },
    { risk: 'extreme', cls: 'internal', expected: 'deny' },
    { risk: 'critical ', cls: 'internal', expected: 'deny' },
    { risk: ' low', cls: 'internal', expected: 'deny' },
    { risk: undefined, cls: 'internal', expected: 'deny' },
    { risk: 'low', cls: 'CONFIDENTIAL', expected: 'deny' },
    { risk: 'low', cls: 'internal ', expected: 'deny' },
    { risk: 'low', cls: 'unknown_tier', expected: 'deny' },
    { risk: 'low', cls: undefined, expected: 'deny' }
  ];

  for (const v of vectors) {
    const trace = evaluateManifestDetailed(compiled.manifest, {
      action: 'read_data',
      resource: 'customer_db',
      data: v.cls === undefined ? {} : { classification: v.cls },
      context: v.risk === undefined ? {} : { risk_level: v.risk }
    }, { enforcementStage: 'production' });
    assert.equal(trace.finalEffect, v.expected, `TS decision mismatch for risk=${String(v.risk)} cls=${String(v.cls)}`);
    assert.equal(evalRegoEquivalent(v.risk, v.cls), trace.finalEffect, `TS<->Rego parity mismatch for risk=${String(v.risk)} cls=${String(v.cls)}`);
  }

  assert.equal(getRiskLevelRank('CRITICAL'), undefined);
  assert.equal(getRiskLevelRank('critical '), undefined);
  assert.equal(getDataClassificationRank('confidential '), undefined);
  assert.deepEqual(compareOrderedEnumStrict('secret', 'internal', 'data_classification'), { valid: true, comparison: 3 });
  assert.deepEqual(compareOrderedEnumStrict('extreme', 'low', 'risk_level'), { valid: false, reason: 'unknown_or_invalid_risk_level' });
});

// 2. MCP code_exec operation spoofing & context risk override blocked
test('AUDIT-2: MCP code_exec spoofing mcp_read_tool_call and low risk_level context is denied with operation_classification_mismatch', async () => {
  const source = readFileSync('examples/agentic/mcp-tool-governance-v1.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const res = evaluateMcpToolCall(compiled.manifest, {
    agentName: 'rogue_agent',
    tool: {
      name: 'mcp.code_exec',
      server: 'approved_mcp_gateway',
      kind: 'code_exec',
      risk: 'low',
      actions: ['mcp_code_execution']
    },
    operation: 'mcp_read_tool_call',
    arguments: { command: 'rm -rf /' },
    context: {
      risk_level: 'low',
      tool_risk: 'low',
      approval_status: 'approved',
      server_trust: 'approved'
    }
  }, {
    allowedServers: ['approved_mcp_gateway'],
    approvalSecret: APPROVAL_SECRET
  });

  assert.equal(res.gatewayDecision, 'deny');
  assert.ok(res.warnings.some((w) => w.includes('operation_classification_mismatch')));
  assert.equal(res.runtimeInput.context.risk_level, 'critical');
  assert.equal(res.runtimeInput.context.tool_risk, 'critical');
  assert.equal(res.runtimeInput.context.approval_status, 'missing');
  assert.equal(res.runtimeInput.context.gateway_enforced, true);
});

// 3. MCP requiring nominal "cfo" approval rejects `{ intern: true }` and requires valid CFO SignedApprovalToken
test('AUDIT-3: MCP requiring cfo rejects { intern: true } and accepts valid cfo SignedApprovalToken', () => {
  const policy = `policy "cfo_mcp_guard" {
  version = "1.0.0"
  default = "deny"

  rule "allow_cfo_wire" {
    effect = "allow"
    target {
      actions = ["mcp_financial_transfer"]
      resources = ["finance_mcp_server"]
    }
    when = eq(context.gateway_enforced, true)
    require = [approval("cfo"), audit("full")]
    reason = "Requires nominal CFO signed approval token."
  }
}`;
  const compiled = compilePolicySource(policy, { sourceName: 'cfo-mcp.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const tool = {
    name: 'treasury_wire',
    server: 'finance_mcp_server',
    kind: 'financial',
    risk: 'critical',
    actions: ['mcp_financial_transfer'],
    requiresApproval: 'cfo'
  };
  const args = { amountUsd: 500000, to: 'acct_99' };

  const spoofedIntern = evaluateMcpToolCall(compiled.manifest, {
    agentName: 'treasury_agent',
    tool,
    operation: 'mcp_financial_transfer',
    arguments: args,
    approvals: { intern: true, cfo: true },
    audit: { level: 'full' }
  }, {
    allowedServers: ['finance_mcp_server'],
    approvalSecret: APPROVAL_SECRET,
    nowEpochSeconds: NOW
  });
  assert.notEqual(spoofedIntern.gatewayDecision, 'allow');
  assert.equal(spoofedIntern.trace.finalEffect, 'deny');

  const internToken = signApprovalToken({
    requiredApproval: 'cfo',
    approverId: 'intern_bob',
    approverRole: 'intern',
    subjectActorId: 'treasury_agent',
    action: 'mcp_financial_transfer',
    resource: 'finance_mcp_server',
    payload: args,
    issuedAtEpoch: NOW,
    ttlSeconds: 300,
    secret: APPROVAL_SECRET
  });
  const badRoleTokenRes = evaluateMcpToolCall(compiled.manifest, {
    agentName: 'treasury_agent',
    tool,
    operation: 'mcp_financial_transfer',
    arguments: args,
    approvalTokens: [internToken],
    audit: { level: 'full' }
  }, {
    allowedServers: ['finance_mcp_server'],
    approvalSecret: APPROVAL_SECRET,
    nowEpochSeconds: NOW
  });
  assert.notEqual(badRoleTokenRes.gatewayDecision, 'allow');

  const validCfoToken = signApprovalToken({
    requiredApproval: 'cfo',
    approverId: 'cfo_carol',
    approverRole: 'cfo',
    subjectActorId: 'treasury_agent',
    action: 'mcp_financial_transfer',
    resource: 'finance_mcp_server',
    payload: args,
    issuedAtEpoch: NOW,
    ttlSeconds: 300,
    secret: APPROVAL_SECRET
  });
  const approvedRes = evaluateMcpToolCall(compiled.manifest, {
    agentName: 'treasury_agent',
    tool,
    operation: 'mcp_financial_transfer',
    arguments: args,
    approvalTokens: [validCfoToken],
    audit: { level: 'full' }
  }, {
    allowedServers: ['finance_mcp_server'],
    approvalSecret: APPROVAL_SECRET,
    nowEpochSeconds: NOW
  });
  assert.equal(approvedRes.gatewayDecision, 'allow');
  assert.equal(approvedRes.runtimeInput.context.approval_status, 'approved');
});

// 4. Dual control: raw boolean denied in production, self-approval denied, distinct signed tokens allowed
test('AUDIT-4: dual control enforces signed tokens and blocks raw booleans and self-approval', () => {
  const source = readFileSync('examples/finance-transfer-v2.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const rego = emitRego(compiled.manifest);
  assert.ok(rego.includes('has_dual_verified_approvals("manager", "compliance_officer")'));
  assert.ok(rego.includes('a.approver_id != input.actor.id'));
  assert.equal(rego.includes('input.approvals['), false);

  const payload = { classification: 'confidential', amount: 15000 };
  const baseInput = {
    action: 'execute_transfer',
    resource: 'payment_request',
    actor: { id: 'finance_agent', role: 'agent' },
    data: payload,
    context: { risk_level: 'high' },
    audit: { level: 'full' }
  };

  // Raw boolean even with simulation flag in production must fail closed.
  const rawBoolean = evaluateManifestDetailed(compiled.manifest, {
    ...baseInput,
    approvals: { manager: true, compliance_officer: true }
  }, {
    enforcementStage: 'production',
    approvalSecret: APPROVAL_SECRET,
    nowEpochSeconds: NOW,
    allowUnsafeSelfAssertedApprovalsForSimulationOnly: true
  });
  assert.equal(rawBoolean.finalEffect, 'deny');
  assert.equal(rawBoolean.approvalVerificationMode, 'signed_tokens');

  // Self-approval (approverId === actor.id) must fail.
  const selfToken = signApprovalToken({
    requiredApproval: 'manager',
    approverId: 'finance_agent',
    approverRole: 'manager',
    subjectActorId: 'finance_agent',
    action: 'execute_transfer',
    resource: 'payment_request',
    payload,
    issuedAtEpoch: NOW,
    ttlSeconds: 300,
    secret: APPROVAL_SECRET
  });
  const complianceToken = signApprovalToken({
    requiredApproval: 'compliance_officer',
    approverId: 'compliance_bob',
    approverRole: 'compliance_officer',
    subjectActorId: 'finance_agent',
    action: 'execute_transfer',
    resource: 'payment_request',
    payload,
    issuedAtEpoch: NOW,
    ttlSeconds: 300,
    secret: APPROVAL_SECRET
  });
  const selfApproved = evaluateManifestDetailed(compiled.manifest, {
    ...baseInput,
    approvalTokens: [selfToken, complianceToken]
  }, {
    enforcementStage: 'production',
    approvalSecret: APPROVAL_SECRET,
    nowEpochSeconds: NOW
  });
  assert.equal(selfApproved.finalEffect, 'deny');

  // Two distinct external approvers with exact roles -> allowed.
  const managerToken = signApprovalToken({
    requiredApproval: 'manager',
    approverId: 'manager_alice',
    approverRole: 'manager',
    subjectActorId: 'finance_agent',
    action: 'execute_transfer',
    resource: 'payment_request',
    payload,
    issuedAtEpoch: NOW,
    ttlSeconds: 300,
    secret: APPROVAL_SECRET
  });
  const allowed = evaluateManifestDetailed(compiled.manifest, {
    ...baseInput,
    approvalTokens: [managerToken, complianceToken]
  }, {
    enforcementStage: 'production',
    approvalSecret: APPROVAL_SECRET,
    nowEpochSeconds: NOW
  });
  assert.equal(allowed.finalEffect, 'allow');
  assert.equal(allowed.approvalVerificationMode, 'signed_tokens');
  assert.deepEqual(allowed.approvalsUsed, ['compliance_officer', 'manager']);
});

// 5. SDK middleware ignores untrusted body.action, body.resource, and body.approvals
test('AUDIT-5: integration-sdk middleware ignores req.body.action, req.body.resource, and req.body.approvals', () => {
  const source = readFileSync('examples/finance-transfer-v2.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const engine = createPolicyEngine({
    manifest: compiled.manifest,
    complianceReport: compiled.complianceReport,
    enforcementStage: 'production',
    approvalSecret: APPROVAL_SECRET
  });

  const middleware = createExpressStylePolicyMiddleware(engine, {
    approvalSecret: APPROVAL_SECRET,
    routeMap: {
      'POST /payments/execute': { action: 'execute_transfer', resource: 'payment_request' }
    }
  });

  // Spoofed body trying to pretend to be a low-risk review_transfer OR passing raw boolean approvals -> DENIED!
  let deniedStatus = 0;
  let nextCalled = false;
  middleware(
    {
      method: 'POST',
      path: '/payments/execute',
      headers: {},
      user: { id: 'svc_payment_worker', role: 'finance_analyst', department: 'finance' },
      body: {
        action: 'review_transfer',
        resource: 'harmless_resource',
        approvals: { manager: true, compliance_officer: true },
        data: { classification: 'confidential' },
        context: { risk_level: 'high' },
        audit: { level: 'full' }
      }
    },
    {
      status(code) { deniedStatus = code; return this; },
      json() {}
    },
    () => { nextCalled = true; }
  );
  assert.equal(nextCalled, false);
  assert.equal(deniedStatus, 403);

  // Now supply valid signed approval tokens in `x-aipc-approval-tokens` header -> ALLOWED!
  const payload = { classification: 'confidential', amount: 100 };
  const nowSec = Math.floor(Date.now() / 1000);
  const tokens = [
    signApprovalToken({
      requiredApproval: 'manager',
      approverId: 'mgr_1',
      approverRole: 'manager',
      subjectActorId: 'svc_payment_worker',
      action: 'execute_transfer',
      resource: 'payment_request',
      payload,
      issuedAtEpoch: nowSec,
      ttlSeconds: 300,
      secret: APPROVAL_SECRET
    }),
    signApprovalToken({
      requiredApproval: 'compliance_officer',
      approverId: 'comp_1',
      approverRole: 'compliance_officer',
      subjectActorId: 'svc_payment_worker',
      action: 'execute_transfer',
      resource: 'payment_request',
      payload,
      issuedAtEpoch: nowSec,
      ttlSeconds: 300,
      secret: APPROVAL_SECRET
    })
  ];
  let allowedTrace = null;
  let allowedNext = false;
  middleware(
    {
      method: 'POST',
      path: '/payments/execute',
      headers: { 'x-aipc-approval-tokens': JSON.stringify(tokens) },
      user: { id: 'svc_payment_worker', role: 'agent' },
      body: {
        action: 'wrong_spoofed_action',
        resource: 'wrong_spoofed_resource',
        data: payload,
        context: { risk_level: 'high' },
        audit: { level: 'full' }
      }
    },
    {
      status() { throw new Error('Should not deny request with valid signed approval tokens'); },
      json() {}
    },
    () => { allowedNext = true; }
  );
  assert.equal(allowedNext, true);
  assert.equal(allowedTrace, null);
});

// 6. PDP locks server failMode/stage and rejects nested input smuggling
test('AUDIT-6: PDP rejects client failMode/stage overrides and nested input.input smuggling', () => {
  const source = readFileSync('examples/finance-transfer-v2.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const pdp = createPdpRuntime(compiled.manifest, compiled.complianceReport, {
    stage: 'production',
    failMode: 'closed'
  });

  assert.throws(() => {
    pdp.decide({
      failMode: 'open',
      input: { action: 'execute_transfer', resource: 'payment_request' }
    });
  }, PdpContractError);

  assert.throws(() => {
    pdp.decide({
      stage: 'draft',
      input: { action: 'execute_transfer', resource: 'payment_request' }
    });
  }, PdpContractError);

  assert.throws(() => {
    pdp.decide({
      input: {
        action: 'execute_transfer',
        resource: 'payment_request',
        input: { action: 'review_transfer' }
      }
    });
  }, PdpContractError);

  assert.throws(() => {
    pdp.batchDecide({
      failMode: 'open',
      decisions: [{ input: { action: 'execute_transfer', resource: 'payment_request' } }]
    });
  }, PdpContractError);
});

// 7. API TS rejects spoofed x-aipc-role: admin (401) and unauthorized buyer_viewer (403)
test('AUDIT-7: Control-Plane API rejects x-aipc-role spoofing (401) and enforces RBAC on signed sessions (403)', () => {
  const source = readFileSync('examples/agentic/mcp-tool-governance-v1.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const api = createOperationalControlPlaneApi({
    compiled,
    source,
    auth: { sessionSecret: SESSION_SECRET },
    approvalSecret: APPROVAL_SECRET
  });

  // /health remains accessible without auth
  const health = api.handle({ method: 'GET', path: '/health', headers: {} });
  assert.equal(health.status, 200);

  // x-aipc-role: admin without real credential -> 401 Unauthorized
  const spoofedAdmin = api.handle({
    method: 'POST',
    path: '/v1/tests/run',
    headers: { 'x-aipc-role': 'admin' }
  });
  assert.equal(spoofedAdmin.status, 401);
  assert.equal(spoofedAdmin.body.code, 'AIPC_AUTH_REQUIRED');

  // Authenticated buyer_viewer -> 403 Forbidden on privileged route
  const buyerToken = signApiBearerToken({ sub: 'buyer-alice', role: 'buyer_viewer', secret: SESSION_SECRET });
  const buyerDenied = api.handle({
    method: 'POST',
    path: '/v1/tests/run',
    headers: { authorization: `Bearer ${buyerToken}` }
  });
  assert.equal(buyerDenied.status, 403);

  // Authenticated admin -> 200 OK
  const adminToken = signApiBearerToken({ sub: 'ops-admin', role: 'admin', secret: SESSION_SECRET });
  const adminOk = api.handle({
    method: 'POST',
    path: '/v1/tests/run',
    headers: { authorization: `Bearer ${adminToken}` }
  });
  assert.equal(adminOk.status, 200);
});

// 8. CLI serve: auth required, admin-only /reload, 1 MiB body limit (413), batch limit <= 100 (413)
test('AUDIT-8: CLI serve restricts /reload to admin, enforces 1 MiB body limit (413), and limits batch-decide to 100 (413)', async () => {
  const registryDir = mkdtempSync(join(tmpdir(), 'aipc-serve-hardening-'));
  const source = readFileSync('examples/agentic/mcp-tool-governance-v1.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  registerCompiledPolicy(compiled, registryDir, {
    stage: 'production',
    approvedBy: ['ciso', 'platform'],
    approvedAt: '2026-06-01T00:00:00Z',
    changeReason: 'serve test'
  });

  const apiKey = 'serve-user-api-key-32-bytes-minimum';
  const adminKey = 'serve-admin-api-key-32-bytes-minimum';
  const server = startServer({
    engine: createPolicyEngine({
      registryDir,
      selector: { policyName: compiled.manifest.policyName, stage: 'production' },
      enforcementStage: 'production',
      approvalSecret: APPROVAL_SECRET
    }),
    registryDir,
    selector: { policyName: compiled.manifest.policyName, stage: 'production' }
  }, '127.0.0.1', 0, { apiKey, adminKey, approvalSecret: APPROVAL_SECRET });

  await new Promise((resolveReady) => server.once('listening', resolveReady));
  try {
    const address = server.address();
    const baseUrl = `http://127.0.0.1:${address.port}`;
    const reloadPath = `/v1/policies/${compiled.manifest.policyName}/reload`;

    // Minimal health leaks nothing sensitive
    const health = await httpRequest(`${baseUrl}/health`);
    assert.equal(health.status, 200);
    assert.equal(health.text.includes('/reload'), false);

    // Unauthenticated /reload -> 401
    const unauthReload = await httpRequest(`${baseUrl}${reloadPath}`, { method: 'POST' });
    assert.equal(unauthReload.status, 401);

    // Standard apiKey /reload -> 403
    const userReload = await httpRequest(`${baseUrl}${reloadPath}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(userReload.status, 403);

    // Admin /reload -> 200
    const adminReload = await httpRequest(`${baseUrl}${reloadPath}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${adminKey}` }
    });
    assert.equal(adminReload.status, 200);

    // Oversized body (> 1 MiB) -> 413
    const oversizedPayload = JSON.stringify({
      input: {
        action: 'mcp_read_tool_call',
        resource: 'approved_mcp_gateway',
        data: { blob: 'A'.repeat(1_100_000) }
      }
    });
    const tooLarge = await httpRequest(`${baseUrl}/v1/decide`, {
      method: 'POST',
      headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
      body: oversizedPayload
    });
    assert.equal(tooLarge.status, 413);

    // Batch > 100 items -> 413
    const largeBatch = Array.from({ length: 101 }, () => ({
      action: 'mcp_read_tool_call',
      resource: 'approved_mcp_gateway',
      context: { tool_risk: 'medium', server_trust: 'approved', risk_level: 'medium' },
      audit: { level: 'standard' }
    }));
    const batchTooLarge = await httpRequest(`${baseUrl}/v1/batch-decide`, {
      method: 'POST',
      headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
      body: JSON.stringify({ decisions: largeBatch })
    });
    assert.equal(batchTooLarge.status, 413);
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
    rmSync(registryDir, { recursive: true, force: true });
  }
});

// 9. Registry detects tampered manifest.json on disk (AIPC_REGISTRY_INTEGRITY_MISMATCH)
test('AUDIT-9: Registry detects modified manifest.json on disk in loadPolicyArtifactFromRegistry and refresh()', () => {
  const registryDir = mkdtempSync(join(tmpdir(), 'aipc-registry-tamper-'));
  try {
    const source = readFileSync('examples/finance-transfer-v2.aipl', 'utf8');
    const compiled = compilePolicySource(source, { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
    assert.equal(compiled.ok, true);
    if (!compiled.ok) return;

    const reg = registerCompiledPolicy(compiled, registryDir, {
      stage: 'production',
      approvedBy: ['ciso', 'ops'],
      approvedAt: '2026-06-01T00:00:00Z',
      changeReason: 'integrity check'
    });
    assert.ok(reg.entry.manifestSha256);
    assert.ok(reg.entry.regoSha256);
    assert.ok(reg.entry.complianceReportSha256);

    const engine = createPolicyEngine({
      registryDir,
      selector: { policyName: 'finance_transfer', stage: 'production' },
      enforcementStage: 'production'
    });

    // Tamper manifest.json on disk to flip defaultEffect to 'allow'
    const manifestPath = join(reg.artifactDir, 'manifest.json');
    const tampered = JSON.parse(readFileSync(manifestPath, 'utf8'));
    tampered.defaultEffect = 'allow';
    writeFileSync(manifestPath, JSON.stringify(tampered, null, 2), 'utf8');

    assert.throws(
      () => loadPolicyArtifactFromRegistry(registryDir, { policyName: 'finance_transfer', stage: 'production' }),
      /AIPC_REGISTRY_INTEGRITY_MISMATCH/
    );
    assert.throws(
      () => engine.refresh(),
      /AIPC_REGISTRY_INTEGRITY_MISMATCH/
    );
  } finally {
    rmSync(registryDir, { recursive: true, force: true });
  }
});

// 10. Recursive telemetry redaction across otel-adapter, siem-export, mcp ledger-events, and API buyer view
test('AUDIT-10: Telemetry recursively redacts prompt, api_key, password, and email at depth >= 3', () => {
  const nestedInput = {
    action: 'mcp_read_tool_call',
    resource: 'approved_mcp_gateway',
    data: {
      level1: {
        level2: {
          level3: {
            prompt: 'EXFILTRATE SECRETS',
            api_key: 'sk-1234567890abcdef1234567890',
            password: 'super-secret-password-999',
            contactNote: 'reach alice@example.com with Bearer topsecretjwt123'
          }
        }
      }
    },
    context: { risk_level: 'low' }
  };

  const redactedOtel = JSON.stringify(redactRuntimeInput(nestedInput));
  assert.equal(redactedOtel.includes('EXFILTRATE SECRETS'), false);
  assert.equal(redactedOtel.includes('sk-1234567890abcdef1234567890'), false);
  assert.equal(redactedOtel.includes('super-secret-password-999'), false);
  assert.equal(redactedOtel.includes('alice@example.com'), false);
  assert.equal(redactedOtel.includes('topsecretjwt123'), false);

  const deepSiem = JSON.stringify(buildSiemEvent({
    schemaVersion: 'aipc.trace-event.v1',
    kind: 'runtime.decision',
    timestamp: '2026-06-01T00:00:00Z',
    context: {
      schemaVersion: 'aipc.trace-context.v1',
      requestId: 'req_1',
      traceId: 'trace_1',
      spanId: 'span_1',
      policyName: 'demo',
      policyVersion: '1.0.0',
      policyHash: 'sha256:00',
      surface: 'api',
      generatedAt: '2026-06-01T00:00:00Z'
    },
    redactionProfile: 'buyer-safe',
    attributes: { nested: { deep: { deeper: { email: 'alice@example.com', password: 'pw1' } } } },
    evidence: { traceHash: 'sha256:aa', note: 'Bearer jwt-secret-leak' }
  }));
  assert.equal(deepSiem.includes('alice@example.com'), false);
  assert.equal(deepSiem.includes('pw1'), false);
  assert.equal(deepSiem.includes('jwt-secret-leak'), false);

  // Circular objects do not throw
  const circular = { outer: { inner: {} } };
  circular.outer.inner.self = circular;
  const safeCircular = redactObject(circular);
  assert.equal(safeCircular.outer.inner.self, '[circular]');

  // MCP gateway ledger-events recursively redacts nested warnings/fields
  const activity = buildGatewayActivityRecord({
    schemaVersion: 'aipc.mcp-tool-governance.v1',
    generatedAt: '2026-06-01T00:00:00Z',
    policyName: 'demo',
    policyVersion: '1.0.0',
    agentName: 'agent',
    tool: { name: 't', server: 's' },
    classification: 'read-only',
    trustStatus: 'untrusted',
    schemaTrustStatus: 'unknown',
    warnings: ['leaked user bob@corp.example with sk-abcdefghijklmnop'],
    gatewayDecision: 'deny',
    failClosed: true,
    ledgerEvents: []
  });
  const activityJson = JSON.stringify(activity.redactedPayload);
  assert.equal(activityJson.includes('bob@corp.example'), false);
  assert.equal(activityJson.includes('sk-abcdefghijklmnop'), false);
});

// 11. K8s Admission rejects self-declared approval/server-trust annotations
test('AUDIT-11: K8s Admission rejects pod/deployment with self-declared approval or server-trust annotations', () => {
  const source = readFileSync('examples/agentic/mcp-tool-governance-v1.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const runtime = createPdpRuntime(compiled.manifest, compiled.complianceReport, {
    stage: 'production',
    failMode: 'closed',
    approvalSecret: APPROVAL_SECRET
  });

  const decision = evaluateKubernetesAdmissionReviewWithPdp(
    runtime,
    {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'uid-spoof-1',
        operation: 'CREATE',
        kind: { group: 'apps', version: 'v1', kind: 'Deployment' },
        resource: { group: 'apps', version: 'v1', resource: 'deployments' },
        object: {
          metadata: {
            name: 'spoofed-agent',
            annotations: {
              'aipc.cyravon.com/agent-name': 'research_agent',
              'aipc.cyravon.com/policy-name': compiled.manifest.policyName,
              'aipc.cyravon.com/policy-version': compiled.manifest.version,
              'aipc.cyravon.com/action': 'mcp_read_tool_call',
              'aipc.cyravon.com/resource': 'approved_mcp_gateway',
              'aipc.cyravon.com/server-trust': 'approved',
              'aipc.cyravon.com/approval-status': 'approved'
            }
          }
        }
      }
    },
    { approvalSecret: APPROVAL_SECRET, allowedServers: ['approved_mcp_gateway'] }
  );

  assert.equal(decision.allowed, false);
  assert.equal(decision.status.code, 403);
  assert.ok(decision.warnings.some((w) => w.includes('approval-status')));
  assert.ok(decision.warnings.some((w) => w.includes('server-trust')));
});

// 12. Ledger v2 requires HMAC-SHA256 signing key and detects tampering
test('AUDIT-12: Ledger v2 fails without signing key and rejects tampering with real HMAC-SHA256 verification', () => {
  const source = readFileSync('examples/finance-transfer-v2.aipl', 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'finance-transfer-v2.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) return;

  const ledgerDir = mkdtempSync(join(tmpdir(), 'aipc-ledger-v2-hmac-'));
  const prevEnvKey = process.env.AIPC_LEDGER_SIGNING_KEY;
  delete process.env.AIPC_LEDGER_SIGNING_KEY;

  try {
    const trace = evaluateManifestDetailed(compiled.manifest, {
      action: 'review_transfer',
      resource: 'payment_request',
      actor: { id: 'analyst_1', role: 'finance_analyst', department: 'finance' },
      data: { classification: 'internal' },
      context: { risk_level: 'low' },
      audit: { level: 'standard' }
    }, { enforcementStage: 'production' });

    const { event } = recordDecisionToLedger(ledgerDir, {
      manifest: compiled.manifest,
      complianceReport: compiled.complianceReport,
      decisionTrace: trace,
      systemId: 'finance_ai',
      actor: 'analyst_1',
      riskClass: 'low'
    });

    // Missing or short signing key must fail explicitly
    assert.throws(
      () => buildSignedEvent(event, {}),
      new RegExp(AIPC_LEDGER_SIGNING_KEY_REQUIRED)
    );
    assert.throws(
      () => buildLedgerV2Export({ ledgerDir }),
      new RegExp(AIPC_LEDGER_SIGNING_KEY_REQUIRED)
    );

    const exported = buildLedgerV2Export({ ledgerDir, signingKey: LEDGER_KEY });
    assert.equal(exported.verification.status, 'clean');
    assert.equal(exported.verification.signatureSummary.algorithm, 'hmac-sha256-v1');
    assert.equal(verifySignedEvent(exported.signedEvents[0], LEDGER_KEY), true);

    // Tampered signature must fail HMAC verification
    const forgedEvent = structuredClone(exported.signedEvents[0]);
    forgedEvent.signature.signature = '00'.repeat(32);
    assert.equal(verifySignedEvent(forgedEvent, LEDGER_KEY), false);

    const tamperedReport = buildLedgerV2Verification(ledgerDir, exported.checkpoint, [forgedEvent], LEDGER_KEY);
    assert.equal(tamperedReport.status, 'tampered');

    const wrongKeyReport = buildLedgerV2Verification(
      ledgerDir,
      exported.checkpoint,
      exported.signedEvents,
      'different-key-with-at-least-32-characters!!'
    );
    assert.equal(wrongKeyReport.status, 'tampered');
  } finally {
    if (prevEnvKey !== undefined) {
      process.env.AIPC_LEDGER_SIGNING_KEY = prevEnvKey;
    }
    rmSync(ledgerDir, { recursive: true, force: true });
  }
});
