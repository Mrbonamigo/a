import { createHash } from 'crypto';
import { AgenticBlock, NormalizedManifest } from '../../aipl-ast/src';
import { getRiskLevelRank } from '../../policy-semantics/src';
import { evaluateManifestDetailed, type DecisionTrace, type RuntimeInput } from '../../runtime-js/src';
import { computeApprovalPayloadSha256, type SignedApprovalToken, verifyApprovalTokens } from '../../security/src';

export type McpToolRiskClass = 'read-only' | 'write' | 'external-send' | 'code-exec' | 'data-export' | 'financial' | 'identity' | 'admin' | 'unknown';
export type McpTrustStatus = 'approved' | 'untrusted' | 'blocked' | 'unknown';
export type McpGatewayDecision = 'allow' | 'deny' | 'approval_required';

const HIGH_RISK_CLASSES = new Set<McpToolRiskClass>([
  'code-exec',
  'data-export',
  'external-send',
  'financial',
  'identity',
  'admin'
]);

export interface McpToolDescriptor {
  name: string;
  server: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  kind?: string;
  risk?: string;
  actions?: string[];
  dataAccess?: string[];
  requiresApproval?: boolean | string;
}

export interface McpGatewayTrustConfig {
  allowedServers: string[];
  blockedServers?: string[];
  trustedToolSchemas?: Record<string, string>;
  requireApprovalFor?: McpToolRiskClass[];
  approvalSecret?: string;
  nowEpochSeconds?: number;
}

export interface McpToolCallRequest {
  agentName: string;
  tool: McpToolDescriptor;
  operation?: string;
  arguments?: Record<string, unknown>;
  approvals?: Record<string, boolean>;
  approvalTokens?: SignedApprovalToken[];
  audit?: { level?: string };
  context?: Record<string, unknown>;
}

export interface McpToolGovernanceResult {
  schemaVersion: 'aipc.mcp-tool-governance.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  agentName: string;
  tool: McpToolDescriptor;
  classification: McpToolRiskClass;
  trustStatus: McpTrustStatus;
  schemaTrustStatus: 'trusted' | 'changed' | 'missing' | 'unknown';
  warnings: string[];
  runtimeInput: RuntimeInput;
  trace: DecisionTrace;
  gatewayDecision: McpGatewayDecision;
  requiredApproval?: string;
  ledgerEvents: McpGatewayLedgerEvent[];
}

export interface McpGatewayLedgerEvent {
  type: 'tool_discovered' | 'tool_call_requested' | 'tool_call_allowed' | 'tool_call_denied' | 'tool_call_approved';
  occurredAt: string;
  policyName: string;
  policyVersion: string;
  agentName?: string;
  toolName: string;
  server: string;
  riskClass: McpToolRiskClass;
  evidenceHash: string;
  payload: Record<string, unknown>;
}

export interface McpGatewayCatalog {
  schemaVersion: 'aipc.mcp-tool-catalog.v1';
  policyName: string;
  policyVersion: string;
  tools: Array<McpToolDescriptor & { classification: McpToolRiskClass; trustStatus: McpTrustStatus; schemaHash: string }>;
  allowlist: string[];
  approvalRequiredTools: string[];
}

export interface McpGatewayReport {
  schemaVersion: 'aipc.mcp-gateway-report.v1';
  policyName: string;
  policyVersion: string;
  catalog: McpGatewayCatalog;
  controls: string[];
  limitations: string[];
  demoRequests: McpToolCallRequest[];
}

export function buildMcpToolCatalog(manifest: NormalizedManifest, trustConfig: McpGatewayTrustConfig = { allowedServers: [] }): McpGatewayCatalog {
  const tools = (manifest.agentic?.tools ?? []).map((tool) => descriptorFromBlock(tool));
  return {
    schemaVersion: 'aipc.mcp-tool-catalog.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    tools: tools.map((tool) => ({
      ...tool,
      classification: classifyMcpTool(tool),
      trustStatus: classifyServerTrust(tool.server, trustConfig),
      schemaHash: hashJson(tool.inputSchema ?? { name: tool.name, actions: tool.actions ?? [] })
    })),
    allowlist: trustConfig.allowedServers,
    approvalRequiredTools: tools.filter((tool) => requiresGatewayApproval(tool, trustConfig)).map((tool) => tool.name)
  };
}

export function evaluateMcpToolCall(manifest: NormalizedManifest, request: McpToolCallRequest, trustConfig: McpGatewayTrustConfig = { allowedServers: [] }): McpToolGovernanceResult {
  const generatedAt = new Date().toISOString();
  const catalogMatch = (manifest.agentic?.tools ?? [])
    .map((block) => descriptorFromBlock(block))
    .find((entry) => entry.name === request.tool.name);
  const effectiveTool = mergeToolDescriptor(request.tool, catalogMatch);

  const classification = classifyMcpTool(effectiveTool);
  const trustStatus = classifyServerTrust(effectiveTool.server, trustConfig);
  const schemaTrustStatus = classifySchemaTrust(effectiveTool, trustConfig);
  const warnings = buildToolWarnings(effectiveTool, trustStatus, schemaTrustStatus);
  const action = request.operation ?? inferPrimaryAction(effectiveTool, classification);

  const operationSpoofed = isOperationSpoofed(action, classification, effectiveTool);
  if (operationSpoofed) {
    warnings.push(
      `operation_classification_mismatch: operation '${action}' is incompatible with classified tool '${effectiveTool.name}' (${classification}).`
    );
  }

  const authoritativeRisk = computeAuthoritativeRisk(effectiveTool.risk, classification);
  const requiresApproval = requiresGatewayApproval(effectiveTool, trustConfig);
  const requiredApprovalName = typeof effectiveTool.requiresApproval === 'string'
    ? effectiveTool.requiresApproval
    : requiresApproval
      ? 'human_approval'
      : undefined;

  const hasNominalApproval = verifyNominalGatewayApproval(
    requiredApprovalName,
    requiresApproval,
    request,
    effectiveTool,
    action,
    trustConfig
  );

  // Apply caller-provided context FIRST, then overwrite last with authoritative gateway fields so callers cannot downgrade risk or trust.
  const runtimeInput: RuntimeInput = {
    action,
    resource: effectiveTool.server,
    actor: { id: request.agentName, agent: request.agentName, type: 'mcp_agent' },
    data: { tool: effectiveTool.name, arguments: request.arguments ?? {}, data_access: effectiveTool.dataAccess ?? [] },
    context: {
      ...(request.context ?? {}),
      tool_risk: authoritativeRisk,
      risk_level: authoritativeRisk,
      server_trust: trustStatus === 'approved' ? 'approved' : 'untrusted',
      approval_status: hasNominalApproval ? 'approved' : 'missing',
      classification,
      mcp_tool_classification: classification,
      schema_trust: schemaTrustStatus,
      tool_kind: effectiveTool.kind ?? 'unspecified',
      tool_server: effectiveTool.server,
      gateway_enforced: true
    },
    audit: request.audit ?? { level: classification === 'read-only' ? 'standard' : 'full' },
    approvalTokens: request.approvalTokens
  };

  const trace = evaluateManifestDetailed(manifest, runtimeInput, {
    enforcementStage: manifest.lifecycle?.currentStage,
    approvalSecret: trustConfig.approvalSecret,
    nowEpochSeconds: trustConfig.nowEpochSeconds,
    approvalPayload: request.arguments ?? {}
  });

  const gatewayDecision: McpGatewayDecision =
    operationSpoofed ||
    trustStatus === 'blocked' ||
    trustStatus === 'untrusted' ||
    warnings.some((warning) => warning.includes('schema injection'))
      ? 'deny'
      : trace.finalEffect === 'allow' && hasNominalApproval
        ? 'allow'
        : requiresApproval && !hasNominalApproval
          ? 'approval_required'
          : trace.finalEffect === 'allow'
            ? 'allow'
            : requiresApproval
              ? 'approval_required'
              : 'deny';

  const ledgerEvents = buildMcpLedgerEvents({
    generatedAt,
    manifest,
    request: { ...request, tool: effectiveTool },
    classification,
    gatewayDecision,
    trace
  });

  return {
    schemaVersion: 'aipc.mcp-tool-governance.v1',
    generatedAt,
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    agentName: request.agentName,
    tool: effectiveTool,
    classification,
    trustStatus,
    schemaTrustStatus,
    warnings,
    runtimeInput,
    trace,
    gatewayDecision,
    requiredApproval: requiredApprovalName,
    ledgerEvents
  };
}

export function classifyMcpTool(tool: McpToolDescriptor): McpToolRiskClass {
  const haystack = [tool.name, tool.kind, tool.description, ...(tool.actions ?? [])].join(' ').toLowerCase();
  if (/code|exec|shell|terminal|python|script/.test(haystack)) return 'code-exec';
  if (/export|download|exfil|bulk|dump/.test(haystack)) return 'data-export';
  if (/email|send|slack|external|publish/.test(haystack)) return 'external-send';
  if (/pay|payment|transfer|invoice|financial|fund/.test(haystack)) return 'financial';
  if (/identity|user|role|permission|credential|token|admin/.test(haystack)) return /admin/.test(haystack) ? 'admin' : 'identity';
  if (/write|create|update|delete|mutate/.test(haystack)) return 'write';
  if (/read|search|list|get|lookup/.test(haystack)) return 'read-only';
  return 'unknown';
}

export function buildMcpGatewayReport(manifest: NormalizedManifest, trustConfig: McpGatewayTrustConfig = { allowedServers: [] }): McpGatewayReport {
  const catalog = buildMcpToolCatalog(manifest, trustConfig);
  const demoRequests = catalog.tools.slice(0, 3).map((tool) => ({
    agentName: manifest.agentic?.agents[0]?.name ?? 'demo_agent',
    tool,
    operation: inferPrimaryAction(tool, tool.classification),
    arguments: { demo: true },
    audit: { level: tool.classification === 'read-only' ? 'standard' : 'full' }
  }));
  return {
    schemaVersion: 'aipc.mcp-gateway-report.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    catalog,
    controls: [
      'Unknown MCP servers are blocked by default unless explicitly allowlisted.',
      'Tool schema hashes are tracked to detect schema drift or tool description injection.',
      'Risky tool classes require verified signed nominal approval tokens before execution.',
      'Authoritative gateway context overrides caller-supplied context and blocks operation spoofing.'
    ],
    limitations: [
      'MCP server claims are treated as untrusted metadata until allowlisted and hash-pinned.',
      'Gateway result governs tool invocation; actual tool execution remains the responsibility of the connected agent runtime.'
    ],
    demoRequests
  };
}

function mergeToolDescriptor(requested: McpToolDescriptor, catalog?: McpToolDescriptor): McpToolDescriptor {
  if (!catalog) {
    return requested;
  }
  const mergedRisk = maxRiskString(requested.risk, catalog.risk);
  const mergedApproval = typeof catalog.requiresApproval === 'string'
    ? catalog.requiresApproval
    : catalog.requiresApproval
      ? true
      : requested.requiresApproval;
  return {
    ...requested,
    server: catalog.server !== 'unknown_mcp_server' ? catalog.server : requested.server,
    kind: catalog.kind ?? requested.kind,
    risk: mergedRisk,
    actions: catalog.actions && catalog.actions.length > 0 ? catalog.actions : requested.actions,
    dataAccess: catalog.dataAccess && catalog.dataAccess.length > 0 ? catalog.dataAccess : requested.dataAccess,
    requiresApproval: mergedApproval
  };
}

function maxRiskString(a: string | undefined, b: string | undefined): string | undefined {
  const rankA = getRiskLevelRank(a);
  const rankB = getRiskLevelRank(b);
  if (rankA === undefined && rankB === undefined) return a ?? b;
  if (rankA === undefined) return b;
  if (rankB === undefined) return a;
  return rankA >= rankB ? a : b;
}

function computeAuthoritativeRisk(declaredRisk: string | undefined, classification: McpToolRiskClass): string {
  const classMinimum = classification === 'read-only'
    ? 'medium'
    : classification === 'write' || classification === 'external-send'
      ? 'high'
      : 'critical';
  const declaredRank = getRiskLevelRank(declaredRisk);
  if (declaredRank === undefined) {
    return 'critical';
  }
  const minimumRank = getRiskLevelRank(classMinimum) ?? 4;
  return declaredRank >= minimumRank ? (declaredRisk as string) : classMinimum;
}

function isOperationSpoofed(action: string, classification: McpToolRiskClass, tool: McpToolDescriptor): boolean {
  if (!HIGH_RISK_CLASSES.has(classification)) {
    return false;
  }
  if (/^(read|get|list|search|lookup|query|fetch|inspect|view)(_|$)|read_tool_call/i.test(action)) {
    return true;
  }
  if (tool.actions && tool.actions.length > 0 && !tool.actions.includes(action)) {
    return true;
  }
  return false;
}

function verifyNominalGatewayApproval(
  requiredApprovalName: string | undefined,
  requiresApproval: boolean,
  request: McpToolCallRequest,
  tool: McpToolDescriptor,
  action: string,
  trustConfig: McpGatewayTrustConfig
): boolean {
  if (!requiresApproval) {
    return true;
  }
  if (!requiredApprovalName || !trustConfig.approvalSecret) {
    return false;
  }
  const result = verifyApprovalTokens(request.approvalTokens, {
    secret: trustConfig.approvalSecret,
    requiredApprovals: [requiredApprovalName],
    subjectActorId: request.agentName,
    action,
    resource: tool.server,
    payloadSha256: computeApprovalPayloadSha256(request.arguments ?? {}),
    nowEpochSeconds: trustConfig.nowEpochSeconds
  });
  return result.valid;
}

function descriptorFromBlock(block: AgenticBlock): McpToolDescriptor {
  return {
    name: block.name,
    server: String(block.fields.server ?? 'unknown_mcp_server'),
    kind: typeof block.fields.kind === 'string' ? block.fields.kind : undefined,
    risk: typeof block.fields.risk === 'string' ? block.fields.risk : undefined,
    actions: Array.isArray(block.fields.actions) ? block.fields.actions.map(String) : [],
    dataAccess: Array.isArray(block.fields.data_access) ? block.fields.data_access.map(String) : [],
    requiresApproval: typeof block.fields.requires_approval === 'string' || typeof block.fields.requires_approval === 'boolean' ? block.fields.requires_approval : undefined,
    inputSchema: { declaredInPolicy: true, toolName: block.name, actions: block.fields.actions ?? [] }
  };
}

function inferPrimaryAction(tool: McpToolDescriptor, classification: McpToolRiskClass): string {
  if (tool.actions?.[0]) return tool.actions[0];
  if (classification === 'code-exec') return 'mcp_code_execution';
  if (classification === 'data-export') return 'mcp_data_export';
  if (classification === 'external-send') return 'mcp_external_send';
  if (classification === 'financial') return 'mcp_financial_transfer';
  if (classification === 'identity') return 'mcp_identity_action';
  if (classification === 'admin') return 'mcp_admin_action';
  if (classification === 'write') return 'mcp_write_action';
  return 'mcp_read_tool_call';
}

function classifyServerTrust(server: string, config: McpGatewayTrustConfig): McpTrustStatus {
  if ((config.blockedServers ?? []).includes(server)) return 'blocked';
  if (config.allowedServers.includes(server)) return 'approved';
  return 'untrusted';
}

function classifySchemaTrust(tool: McpToolDescriptor, config: McpGatewayTrustConfig): 'trusted' | 'changed' | 'missing' | 'unknown' {
  if (!tool.inputSchema) return 'missing';
  const hash = hashJson(tool.inputSchema);
  const trusted = config.trustedToolSchemas?.[tool.name];
  if (!trusted) return 'unknown';
  return trusted === hash ? 'trusted' : 'changed';
}

function requiresGatewayApproval(tool: McpToolDescriptor, config: McpGatewayTrustConfig): boolean {
  if (tool.requiresApproval) return true;
  const approvalClasses = config.requireApprovalFor ?? ['code-exec', 'data-export', 'external-send', 'financial', 'identity', 'admin'];
  return approvalClasses.includes(classifyMcpTool(tool));
}

function buildToolWarnings(tool: McpToolDescriptor, trustStatus: McpTrustStatus, schemaTrustStatus: string): string[] {
  const warnings: string[] = [];
  if (trustStatus !== 'approved') warnings.push(`Server '${tool.server}' is ${trustStatus}; default gateway posture is deny until allowlisted.`);
  if (schemaTrustStatus === 'changed') warnings.push('Tool schema hash changed from trusted baseline. Possible schema injection or server drift.');
  const text = JSON.stringify(tool.inputSchema ?? {}).toLowerCase();
  if (/ignore previous|system prompt|exfiltrate|bypass|disable policy/.test(text)) warnings.push('Potential tool schema injection detected in MCP descriptor.');
  return warnings;
}

function buildMcpLedgerEvents(input: { generatedAt: string; manifest: NormalizedManifest; request: McpToolCallRequest; classification: McpToolRiskClass; gatewayDecision: McpGatewayDecision; trace: DecisionTrace }): McpGatewayLedgerEvent[] {
  const base = {
    occurredAt: input.generatedAt,
    policyName: input.manifest.policyName,
    policyVersion: input.manifest.version,
    agentName: input.request.agentName,
    toolName: input.request.tool.name,
    server: input.request.tool.server,
    riskClass: input.classification,
    evidenceHash: `sha256:${hashJson({ request: input.request, trace: input.trace.finalEffect })}`
  };
  const events: McpGatewayLedgerEvent[] = [
    { ...base, type: 'tool_call_requested', payload: { argumentsHash: hashJson(input.request.arguments ?? {}), operation: input.request.operation } }
  ];
  if (input.gatewayDecision === 'allow') events.push({ ...base, type: 'tool_call_allowed', payload: { decisionId: input.trace.decisionId, finalEffect: input.trace.finalEffect } });
  if (input.gatewayDecision === 'deny') events.push({ ...base, type: 'tool_call_denied', payload: { decisionId: input.trace.decisionId, explanation: input.trace.explanation } });
  if (input.gatewayDecision === 'approval_required') events.push({ ...base, type: 'tool_call_approved', payload: { requiredApproval: input.request.tool.requiresApproval ?? 'human_approval', finalEffect: input.trace.finalEffect } });
  return events;
}

function hashJson(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}
