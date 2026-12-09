import { NormalizedManifest } from '../../../packages/aipl-ast/src';
import { evaluateMcpToolCall, type McpGatewayTrustConfig, type McpToolCallRequest, type McpToolGovernanceResult } from '../../../packages/mcp-gateway/src';

export type McpGatewayOutcome = McpToolGovernanceResult | McpGatewayFailClosedResult;

export interface McpGatewayFailClosedResult {
  schemaVersion: 'aipc.mcp-tool-governance.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  agentName: string;
  tool: McpToolCallRequest['tool'];
  classification: 'unknown';
  trustStatus: 'unknown';
  schemaTrustStatus: 'unknown';
  warnings: string[];
  gatewayDecision: 'deny';
  failClosed: true;
  ledgerEvents: Array<{
    type: 'tool_call_denied';
    occurredAt: string;
    policyName: string;
    policyVersion: string;
    agentName: string;
    toolName: string;
    server: string;
    riskClass: 'unknown';
    evidenceHash: string;
    payload: Record<string, unknown>;
  }>;
}

export interface McpPolicyClient {
  readonly mode: 'local-policy-engine' | 'fail-closed';
  evaluate(request: McpToolCallRequest): McpGatewayOutcome;
}

export function createLocalMcpPolicyClient(manifest: NormalizedManifest, trustConfig: McpGatewayTrustConfig = { allowedServers: [] }): McpPolicyClient {
  return {
    mode: 'local-policy-engine',
    evaluate(request) {
      return evaluateMcpToolCall(manifest, request, trustConfig);
    }
  };
}

export function createFailClosedMcpPolicyClient(manifest: Pick<NormalizedManifest, 'policyName' | 'version'>, reason = 'PDP unavailable or policy client not configured.'): McpPolicyClient {
  return {
    mode: 'fail-closed',
    evaluate(request) {
      const generatedAt = new Date().toISOString();
      const evidenceHash = `sha256:${Buffer.from(`${request.agentName}:${request.tool.name}:${reason}`).toString('hex').slice(0, 64)}`;
      return {
        schemaVersion: 'aipc.mcp-tool-governance.v1',
        generatedAt,
        policyName: manifest.policyName,
        policyVersion: manifest.version,
        agentName: request.agentName,
        tool: request.tool,
        classification: 'unknown',
        trustStatus: 'unknown',
        schemaTrustStatus: 'unknown',
        warnings: [reason, 'Gateway is configured to fail closed when policy evaluation is unavailable.'],
        gatewayDecision: 'deny',
        failClosed: true,
        ledgerEvents: [
          {
            type: 'tool_call_denied',
            occurredAt: generatedAt,
            policyName: manifest.policyName,
            policyVersion: manifest.version,
            agentName: request.agentName,
            toolName: request.tool.name,
            server: request.tool.server,
            riskClass: 'unknown',
            evidenceHash,
            payload: { reason, finalEffect: 'deny', failClosed: true }
          }
        ]
      };
    }
  };
}
