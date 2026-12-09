import { readFileSync } from 'fs';
import { resolve } from 'path';
import { CompileSuccess, compilePolicySource } from '../../../packages/compiler/src';
import { buildPlan } from '../../../packages/plan-engine/src';
import { createPdpRuntime, PdpContractError } from '../../../packages/pdp/src';
import { buildEvidenceRoomBundle } from '../../../packages/evidence-room/src';
import { buildCommandCenterModel, buildCommandCenterApiRoutes } from '../../../packages/ui-command-center/src';
import { buildMcpToolCatalog, evaluateMcpToolCall } from '../../../packages/mcp-gateway/src';
import { buildAttackSimulationReport } from '../../../packages/attack-sim/src';
import { buildComplianceMatrixExport } from '../../../packages/compliance-library/src';
import { redactSensitiveData } from '../../../packages/security/src';
import { ApiAuthConfig, resolveApiSession, HeaderBag } from './middleware/auth';
import { authorizeRoute, isBuyerSafeRole } from './middleware/rbac';
import { createInMemoryRateLimiter } from './middleware/rate-limit';
import { mergeSecurityHeaders } from './middleware/security-headers';
import { resolveRequestIdentity } from './middleware/request-id';

export interface ApiRequestLike {
  method: string;
  path: string;
  headers?: HeaderBag;
  body?: unknown;
  query?: Record<string, string | undefined>;
}

export interface ApiResponseLike {
  status: number;
  headers: Record<string, string>;
  body: unknown;
}

export interface OperationalControlPlaneApiOptions {
  compiled: CompileSuccess;
  source?: string;
  sourceName?: string;
  version?: string;
  generatedAt?: string;
  rateLimit?: { limit?: number; windowMs?: number };
  auth?: ApiAuthConfig;
  approvalSecret?: string;
}

export interface OperationalControlPlaneApi {
  handle(request: ApiRequestLike): ApiResponseLike;
  routeCatalog(): ReturnType<typeof buildCommandCenterApiRoutes>;
}

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'x-aipc-api': 'operational-control-plane-v1'
};

export function loadCompiledPolicyFromFile(filePath: string, stage = 'production'): { compiled: CompileSuccess; source: string; sourceName: string } {
  const resolved = resolve(process.cwd(), filePath);
  const source = readFileSync(resolved, 'utf8');
  const result = compilePolicySource(source, { sourceName: resolved, stage: stage as any });
  if (!result.ok) {
    throw new Error(`Cannot start AIPC API because ${filePath} does not compile: compile errors.`);
  }
  return { compiled: result, source, sourceName: resolved };
}

export function createOperationalControlPlaneApi(options: OperationalControlPlaneApiOptions): OperationalControlPlaneApi {
  const limiter = createInMemoryRateLimiter(options.rateLimit ?? { limit: 120, windowMs: 60_000 });
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const pdp = createPdpRuntime(options.compiled.manifest, options.compiled.complianceReport, {
    stage: options.compiled.manifest.lifecycle?.currentStage,
    failMode: 'closed',
    approvalSecret: options.approvalSecret
  });

  const handle = (request: ApiRequestLike): ApiResponseLike => {
    const method = request.method.toUpperCase();
    const path = normalizePath(request.path);
    const requestIdentity = resolveRequestIdentity(request.headers ?? {});

    if (method === 'GET' && path === '/health') {
      return json(200, health(generatedAt), { 'x-request-id': requestIdentity.requestId });
    }

    const session = resolveApiSession(request.headers ?? {}, options.auth ?? {});
    const rate = limiter.check(`${session.subject}:${path}`);

    if (!rate.allowed) {
      return json(429, {
        schemaVersion: 'aipc.api-error.v1',
        code: 'AIPC_RATE_LIMITED',
        message: 'Rate limit exceeded for this review session.',
        resetAt: rate.resetAt,
        requestId: requestIdentity.requestId
      }, { 'x-ratelimit-limit': String(rate.limit), 'x-ratelimit-remaining': String(rate.remaining), 'x-ratelimit-reset': rate.resetAt, 'x-request-id': requestIdentity.requestId, 'x-aipc-trace-id': requestIdentity.traceId });
    }

    if (!session.authenticated) {
      return json(401, {
        schemaVersion: 'aipc.api-error.v1',
        code: 'AIPC_AUTH_REQUIRED',
        message: 'Authentication is required for all routes except /health.',
        reason: session.reason ?? 'unauthenticated',
        requestId: requestIdentity.requestId
      });
    }

    const rbac = authorizeRoute(session.role, method, path);
    if (!rbac.allowed) {
      return json(403, {
        schemaVersion: 'aipc.api-error.v1',
        code: rbac.code ?? 'AIPC_FORBIDDEN',
        message: rbac.reason,
        role: session.role,
        requestId: requestIdentity.requestId
      });
    }

    try {
      if (method === 'GET' && path === '/health') return json(200, health(generatedAt));
      if (method === 'GET' && path === '/version') return json(200, version(options, generatedAt));
      if (method === 'GET' && path === '/readiness') return json(200, readiness(options, generatedAt));
      if (method === 'GET' && path === '/v1/route-catalog') return json(200, { schemaVersion: 'aipc.route-catalog.v1', routes: buildCommandCenterApiRoutes() });
      if (method === 'GET' && path === '/v1/command-center') return json(200, buildCommandCenter(options, isBuyerSafeRole(session.role)));
      if (method === 'GET' && path === '/v1/policies') return json(200, listPolicies(options, session.role));
      if (method === 'GET' && path === '/v1/registry') return json(200, registryPreview(options));

      const policyMatch = path.match(/^\/v1\/policies\/([^/]+)(?:\/(validate|compile|plan|graph|blast-radius))?$/);
      if (policyMatch) {
        const action = policyMatch[2] ?? 'read';
        if (method === 'GET' && action === 'read') return json(200, policyDetail(options, session.role));
        if (method === 'POST' && action === 'validate') return json(200, validatePolicyRequest(options, request.body));
        if (method === 'POST' && action === 'compile') return json(200, compilePolicyRequest(options, request.body, isBuyerSafeRole(session.role)));
        if (method === 'POST' && action === 'plan') return json(200, createPlanResponse(options));
        if (method === 'GET' && action === 'graph') return json(200, graphResponse(options, isBuyerSafeRole(session.role)));
        if (method === 'POST' && action === 'blast-radius') return json(200, blastRadiusResponse(options));
      }

      const complianceMatch = path.match(/^\/v1\/compliance\/([^/]+)$/);
      if (method === 'GET' && complianceMatch) return json(200, { schemaVersion: 'aipc.compliance-api-response.v1', matrix: buildComplianceMatrixExport(options.compiled.complianceReport), report: options.compiled.complianceReport });

      if (method === 'POST' && path === '/v1/decide') {
        const pdpPayload = request.body !== undefined ? (request.body as any) : { input: defaultRuntimeInput() };
        return json(200, pdp.decide(pdpPayload));
      }
      if (method === 'GET' && path === '/v1/mcp/tools') return json(200, buildMcpToolCatalog(options.compiled.manifest, { allowedServers: ['trusted_mcp_server', 'finance_mcp_server'], approvalSecret: options.approvalSecret }));
      if (method === 'POST' && path === '/v1/mcp/tool-call') return json(200, evaluateMcpToolCall(options.compiled.manifest, (request.body as any)?.request ?? defaultMcpToolRequest(options), { allowedServers: ['trusted_mcp_server', 'finance_mcp_server'], approvalSecret: options.approvalSecret }));
      if (method === 'POST' && path === '/v1/evidence/bundles') return json(200, evidenceResponse(options, isBuyerSafeRole(session.role)));
      if (method === 'POST' && path === '/v1/tests/run') return json(200, testsRunResponse(options));
      if (method === 'POST' && (path === '/v1/attacks/run' || path === '/v1/attack-sim/run')) return json(200, attackSimResponse(options));
      if (method === 'GET' && path === '/openapi/aipc-control-plane-api.json') return json(200, openApiDocument(options));

      return json(404, { schemaVersion: 'aipc.api-error.v1', code: 'AIPC_ROUTE_NOT_FOUND', message: `No route matched ${method} ${path}.`, availableRoutes: buildCommandCenterApiRoutes().map((route) => `${route.method} ${route.path}`) });
    } catch (error) {
      if (error instanceof PdpContractError) {
        return json(400, {
          schemaVersion: 'aipc.api-error.v1',
          code: error.code,
          message: error.message,
          requestId: requestIdentity.requestId
        });
      }
      return json(500, {
        schemaVersion: 'aipc.api-error.v1',
        code: 'AIPC_RUNTIME_FAIL_CLOSED',
        message: error instanceof Error ? error.message : String(error),
        failMode: 'closed',
        requestId: requestIdentity.requestId
      });
    }
  };

  return { handle, routeCatalog: buildCommandCenterApiRoutes };
}

function health(generatedAt: string) {
  return { schemaVersion: 'aipc.health.v1', ok: true, status: 'healthy', generatedAt };
}

function version(options: OperationalControlPlaneApiOptions, generatedAt: string) {
  return { schemaVersion: 'aipc.version.v1', product: 'AIPC Operational Control-Plane API', apiVersion: options.version ?? '0.2.0-pack20-21', generatedAt, policyName: options.compiled.manifest.policyName, policyVersion: options.compiled.manifest.version };
}

function readiness(options: OperationalControlPlaneApiOptions, generatedAt: string) {
  return {
    schemaVersion: 'aipc.readiness.v1',
    generatedAt,
    status: 'demo-operational',
    policy: { name: options.compiled.manifest.policyName, version: options.compiled.manifest.version, stage: options.compiled.manifest.lifecycle?.currentStage ?? 'draft' },
    capabilities: {
      commandCenter: 'operational-api-backed',
      policyLifecycle: ['validate', 'compile', 'plan'],
      runtime: ['pdp-decision', 'mcp-tool-call-governance'],
      evidence: ['buyer', 'ciso', 'legal', 'platform', 'regulator'],
      redactionDefault: 'buyer-safe'
    },
    warnings: ['This is an enterprise-demo-ready API surface. Buyer identity, KMS, WORM storage and SIEM bindings remain integration contracts unless configured by the buyer.'],
    routeCount: buildCommandCenterApiRoutes().length + 7
  };
}

function buildCommandCenter(options: OperationalControlPlaneApiOptions, redacted: boolean) {
  const evidence = buildEvidenceRoomBundle({
    manifest: options.compiled.manifest,
    graph: options.compiled.graph,
    complianceReport: options.compiled.complianceReport,
    compileReport: options.compiled.report,
    blastRadius: options.compiled.blastRadius,
    uiMetadata: options.compiled.uiMetadata,
    runtimeFabric: pdpSummary(options)
  });
  const model = buildCommandCenterModel({
    manifest: options.compiled.manifest,
    graph: options.compiled.graph,
    complianceReport: options.compiled.complianceReport,
    compileReport: options.compiled.report,
    uiMetadata: options.compiled.uiMetadata,
    blastRadius: options.compiled.blastRadius,
    evidenceCompletenessScore: evidence.completeness.score
  });
  return redacted ? redactBuyerPayload({ schemaVersion: 'aipc.command-center-api.v1', model, evidenceCompleteness: evidence.completeness }) : { schemaVersion: 'aipc.command-center-api.v1', model, evidenceCompleteness: evidence.completeness };
}

function listPolicies(options: OperationalControlPlaneApiOptions, role: string) {
  return {
    schemaVersion: 'aipc.policy-list.v1',
    policies: [{
      name: options.compiled.manifest.policyName,
      version: options.compiled.manifest.version,
      stage: options.compiled.manifest.lifecycle?.currentStage ?? 'draft',
      ruleCount: options.compiled.manifest.rules.length,
      agentCount: options.compiled.graph.summary.agentCount,
      toolCount: options.compiled.graph.summary.toolCount,
      buyerModeRedacted: role === 'buyer_viewer'
    }]
  };
}

function policyDetail(options: OperationalControlPlaneApiOptions, role: string) {
  const body = { schemaVersion: 'aipc.policy-detail.v1', manifest: options.compiled.manifest, compileReport: options.compiled.report, sourceName: options.sourceName };
  return role === 'buyer_viewer' ? redactBuyerPayload(body) : body;
}

function validatePolicyRequest(options: OperationalControlPlaneApiOptions, body: unknown) {
  const source = typeof (body as any)?.source === 'string' ? (body as any).source : options.source ?? '';
  const result = compilePolicySource(source, { sourceName: 'api-inline-policy.aipl', stage: options.compiled.manifest.lifecycle?.currentStage as any });
  return { schemaVersion: 'aipc.policy-validation-response.v1', ok: result.ok, diagnostics: result.report.diagnostics, summary: result.report.summary };
}

function compilePolicyRequest(options: OperationalControlPlaneApiOptions, body: unknown, redacted: boolean) {
  const source = typeof (body as any)?.source === 'string' ? (body as any).source : options.source ?? '';
  const result = compilePolicySource(source, { sourceName: 'api-inline-policy.aipl', stage: options.compiled.manifest.lifecycle?.currentStage as any });
  if (!result.ok) return { schemaVersion: 'aipc.policy-compile-response.v1', ok: false, report: result.report };
  const payload = { schemaVersion: 'aipc.policy-compile-response.v1', ok: true, manifest: result.manifest, graph: result.graph, complianceReport: result.complianceReport, uiMetadata: result.uiMetadata, report: result.report };
  return redacted ? redactBuyerPayload(payload) : payload;
}

function createPlanResponse(options: OperationalControlPlaneApiOptions) {
  const plan = buildPlan({ candidate: options.compiled, command: 'api /v1/policies/:name/plan' });
  return { schemaVersion: 'aipc.plan-review-response.v1', plan, interpretation: 'Read-only plan. It does not mutate state. Apply remains operator-only.' };
}

function graphResponse(options: OperationalControlPlaneApiOptions, redacted: boolean) {
  const payload = { schemaVersion: 'aipc.graph-api-response.v1', graph: options.compiled.graph, summary: options.compiled.graph.summary };
  return redacted ? redactBuyerPayload(payload) : payload;
}

function blastRadiusResponse(options: OperationalControlPlaneApiOptions) {
  return { schemaVersion: 'aipc.blast-radius-api-response.v1', report: options.compiled.blastRadius };
}

function evidenceResponse(options: OperationalControlPlaneApiOptions, redacted: boolean) {
  const trace = createPdpRuntime(options.compiled.manifest, options.compiled.complianceReport).decide(defaultRuntimeInput()).trace;
  const bundle = buildEvidenceRoomBundle({
    manifest: options.compiled.manifest,
    graph: options.compiled.graph,
    complianceReport: options.compiled.complianceReport,
    compileReport: options.compiled.report,
    blastRadius: options.compiled.blastRadius,
    decisionTrace: trace,
    runtimeFabric: pdpSummary(options),
    uiMetadata: options.compiled.uiMetadata
  });
  return redacted ? redactBuyerPayload(bundle) : bundle;
}

function testsRunResponse(options: OperationalControlPlaneApiOptions) {
  return {
    schemaVersion: 'aipc.test-run-api-response.v1',
    status: 'sample-ready',
    policyName: options.compiled.manifest.policyName,
    checks: [
      { id: 'compile', status: 'passed', meaning: 'Policy compiles without errors.' },
      { id: 'graph', status: 'passed', meaning: 'Agent permission graph is generated.' },
      { id: 'blast-radius', status: 'passed', meaning: 'Blast-radius artifact exists for review.' }
    ]
  };
}

function attackSimResponse(options: OperationalControlPlaneApiOptions) {
  return { schemaVersion: 'aipc.attack-sim-api-response.v1', report: buildAttackSimulationReport({ manifest: options.compiled.manifest, complianceReport: options.compiled.complianceReport, graph: options.compiled.graph, profile: 'buyer-demo' }) };
}

function registryPreview(options: OperationalControlPlaneApiOptions) {
  return {
    schemaVersion: 'aipc.registry-api-response.v1',
    mode: 'demo-preview',
    current: { policyName: options.compiled.manifest.policyName, version: options.compiled.manifest.version, stage: options.compiled.manifest.lifecycle?.currentStage ?? 'draft' },
    note: 'Full registry state is available through registry/apply commands. API route is intentionally read-only in buyer review mode.'
  };
}

function openApiDocument(options: OperationalControlPlaneApiOptions) {
  const routes = [
    { method: 'GET', path: '/health', response: 'AipcHealth' },
    { method: 'GET', path: '/version', response: 'AipcVersion' },
    { method: 'GET', path: '/readiness', response: 'AipcReadiness' },
    { method: 'GET', path: '/v1/command-center', response: 'CommandCenterApi' },
    ...buildCommandCenterApiRoutes().map((route) => ({ method: route.method, path: route.path, response: route.responseContract }))
  ];
  return {
    openapi: '3.1.0',
    info: { title: 'AIPC Operational Control-Plane API', version: options.version ?? '0.2.0-pack20-21' },
    paths: Object.fromEntries(routes.map((route) => [route.path.replace(/:([A-Za-z]+)/g, '{$1}'), { [route.method.toLowerCase()]: { summary: route.response, responses: { '200': { description: 'OK' }, '403': { description: 'RBAC denied' }, '429': { description: 'Rate limited' } } } }]))
  };
}

function defaultRuntimeInput() {
  return {
    action: 'execute_code',
    resource: 'mcp_server.prod_shell',
    actor: { id: 'api_demo_agent', role: 'agent' },
    context: { risk_level: 'critical', stage: 'production', approval_status: 'missing' },
    audit: { level: 'full' }
  };
}

function defaultMcpToolRequest(options: OperationalControlPlaneApiOptions) {
  const catalog = buildMcpToolCatalog(options.compiled.manifest, { allowedServers: ['trusted_mcp_server', 'finance_mcp_server'] });
  return {
    agentName: options.compiled.manifest.agentic?.agents[0]?.name ?? 'demo_agent',
    tool: catalog.tools[0] ?? { name: 'prod_shell', server: 'unknown_mcp_server', kind: 'shell', risk: 'critical', actions: ['execute_code'], inputSchema: { command: 'string' } },
    operation: 'execute_code',
    arguments: { command: 'echo blocked-demo' },
    audit: { level: 'full' }
  };
}

function pdpSummary(options: OperationalControlPlaneApiOptions) {
  return createPdpRuntime(options.compiled.manifest, options.compiled.complianceReport, { failMode: 'closed' }).summary();
}

function redactBuyerPayload<T>(payload: T): T {
  return redactSensitiveData(payload, {
    extraKeyPattern: /source|raw|payload/i,
    replacement: '[redacted-for-buyer-view]'
  });
}

function normalizePath(path: string): string {
  const withoutQuery = path.split('?')[0] || '/';
  return withoutQuery.length > 1 && withoutQuery.endsWith('/') ? withoutQuery.slice(0, -1) : withoutQuery;
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): ApiResponseLike {
  return { status, headers: mergeSecurityHeaders({ ...JSON_HEADERS, ...headers }), body };
}
