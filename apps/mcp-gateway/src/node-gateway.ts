// MCP gateway that asks the AIPC Node before a tool call reaches its server. The gateway
// holds no policy and makes no decision of its own. It forwards only a decision it has
// verified itself: signed by a trusted Node key, a permit, unexpired, and bound to this
// principal, this tool definition and these exact arguments. On anything else (including a
// Node it cannot reach, or a TLS hop it should not have trusted) the upstream server is
// never called.
import {
  NodeRequestError,
  payloadDigest,
  toolDefinitionHash,
  verifyDecisionSignature,
  type DecisionEnvelope,
  type DecisionTrustStore,
  type NodeClient
} from '../../../packages/node-client/src/index.js';

/** A tool as the server lists it in `tools/list`. Every field is hashed, not only these. */
export interface UpstreamTool {
  name: string;
  inputSchema: unknown;
  description?: string;
  [field: string]: unknown;
}

export interface UpstreamMcpServer {
  /** Gateway name of the server: letters, digits, `_`, `-`. Becomes `mcp.<name>.<tool>`. */
  name: string;
  /** Trust status from the gateway's vetting, passed to policies as `context.server_trust`. */
  trust: string;
  listTools(): Promise<UpstreamTool[]>;
  callTool(tool: string, args: Record<string, unknown>): Promise<unknown>;
}

export interface NodeMcpGatewayOptions {
  node: NodeClient;
  policyId: string;
  expectedPolicyHash?: string;
  servers: UpstreamMcpServer[];
  /** Reviewed tool definitions by `<server>/<tool>`: `toolDefinitionHash` of the definition as reviewed. */
  reviewedToolSchemas?: Record<string, string>;
  /**
   * Public keys of the Node's decision signers (the trust file `aipc-authority-keys` writes).
   * Configure it out of band: keys fetched over the same connection as the decisions would
   * prove nothing.
   */
  decisionTrust: DecisionTrustStore;
  /** Seconds since the epoch. Tests inject it; production uses the system clock. */
  now?: () => number;
  /** Tolerated clock difference with the Node, in seconds. Default 30. */
  maxClockSkewSeconds?: number;
}

export interface GatewayToolCall {
  charterId: string;
  principalId: string;
  server: string;
  tool: string;
  arguments?: Record<string, unknown>;
  callId: string;
  resource?: string;
  context?: Record<string, unknown>;
  resourceAttributes?: Record<string, unknown>;
}

export type GatewayToolCallResult =
  | { status: 'forwarded'; result: unknown; decision: DecisionEnvelope }
  | { status: 'approval_required'; approvers: string[]; decision: DecisionEnvelope }
  | { status: 'refused'; reasonCodes: string[]; decision?: DecisionEnvelope };

export const REASON_UNKNOWN_SERVER = 'AIPC-GATEWAY-UNKNOWN-SERVER';
export const REASON_UNKNOWN_TOOL = 'AIPC-GATEWAY-UNKNOWN-TOOL';
export const REASON_UPSTREAM_LIST_FAILED = 'AIPC-GATEWAY-UPSTREAM-LIST-FAILED';
export const REASON_NODE_UNAVAILABLE = 'AIPC-GATEWAY-NODE-UNAVAILABLE';
export const REASON_NODE_REJECTED = 'AIPC-GATEWAY-NODE-REJECTED';
export const REASON_DECISION_UNVERIFIED = 'AIPC-GATEWAY-DECISION-SIGNATURE-INVALID';
export const REASON_DECISION_MISMATCH = 'AIPC-GATEWAY-DECISION-NOT-FOR-THIS-CALL';
export const REASON_DECISION_EXPIRED = 'AIPC-GATEWAY-DECISION-EXPIRED';

/**
 * Why a decision may not be acted on for this call, or `undefined` when it may. Checks the
 * signature first, then that what was signed is a permit for exactly this call.
 */
export function checkDecisionForForward(
  decision: DecisionEnvelope,
  expected: { action: string; principalId: string; charterId: string; callId: string; toolDefinition: unknown; arguments: unknown },
  trust: DecisionTrustStore,
  nowEpoch: number,
  maxClockSkewSeconds = 30
): string | undefined {
  if (!verifyDecisionSignature(decision, trust)) return REASON_DECISION_UNVERIFIED;
  const bound =
    decision.effect === 'permit' &&
    decision.action === expected.action &&
    decision.principalId === expected.principalId &&
    decision.charterId === expected.charterId &&
    decision.requestId === expected.callId &&
    decision.toolSchemaHash === toolDefinitionHash(expected.toolDefinition) &&
    decision.payloadSha256 === payloadDigest(expected.arguments);
  if (!bound) return REASON_DECISION_MISMATCH;
  const issued = decision.issuedAtEpoch;
  const expires = decision.expiresAtEpoch;
  if (typeof issued !== 'number' || typeof expires !== 'number') return REASON_DECISION_MISMATCH;
  if (nowEpoch > expires || issued > nowEpoch + maxClockSkewSeconds) return REASON_DECISION_EXPIRED;
  return undefined;
}

export interface NodeMcpGateway {
  callTool(call: GatewayToolCall): Promise<GatewayToolCallResult>;
}

export function createNodeMcpGateway(options: NodeMcpGatewayOptions): NodeMcpGateway {
  const servers = new Map(options.servers.map((server) => [server.name, server]));
  if (servers.size !== options.servers.length) throw new Error('MCP server names must be unique.');
  if (!options.decisionTrust || !Array.isArray(options.decisionTrust.keys) || options.decisionTrust.keys.length === 0) {
    throw new Error('decisionTrust with the Node decision keys is required: the gateway forwards only decisions it can verify.');
  }
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));

  return {
    async callTool(call) {
      const server = servers.get(call.server);
      if (!server) return { status: 'refused', reasonCodes: [REASON_UNKNOWN_SERVER] };

      // The definition is read from the server for every call and sent whole: a description
      // or schema changed after review is exactly what the decision must see.
      let tool: UpstreamTool | undefined;
      try {
        tool = (await server.listTools()).find((candidate) => candidate.name === call.tool);
      } catch {
        return { status: 'refused', reasonCodes: [REASON_UPSTREAM_LIST_FAILED] };
      }
      if (!tool) return { status: 'refused', reasonCodes: [REASON_UNKNOWN_TOOL] };

      const args = call.arguments ?? {};
      let answer;
      try {
        answer = await options.node.decideMcpToolCall({
          policyId: options.policyId,
          expectedPolicyHash: options.expectedPolicyHash,
          charterId: call.charterId,
          principalId: call.principalId,
          server: server.name,
          tool: tool.name,
          arguments: args,
          toolDefinition: tool,
          reviewedToolSchemaHash: options.reviewedToolSchemas?.[`${server.name}/${tool.name}`],
          callId: call.callId,
          resource: call.resource,
          // What the gateway knows wins over what the caller says about the server.
          context: { ...(call.context ?? {}), server_trust: server.trust },
          resourceAttributes: call.resourceAttributes
        });
      } catch (error) {
        const rejected = error instanceof NodeRequestError && error.status !== undefined && error.status >= 400 && error.status < 500;
        return { status: 'refused', reasonCodes: [rejected ? REASON_NODE_REJECTED : REASON_NODE_UNAVAILABLE] };
      }

      const decision = answer.decision;
      if (answer.outcome === 'await_approval') {
        const approvers = decision.obligations.flatMap((obligation) => (obligation.kind === 'approval' ? obligation.roles ?? [] : []));
        return { status: 'approval_required', approvers, decision };
      }
      if (answer.outcome !== 'forward') return { status: 'refused', reasonCodes: decision.reasonCodes ?? [], decision };
      const objection = checkDecisionForForward(
        decision,
        { action: `mcp.${server.name}.${tool.name}`, principalId: call.principalId, charterId: call.charterId, callId: call.callId, toolDefinition: tool, arguments: args },
        options.decisionTrust,
        now(),
        options.maxClockSkewSeconds
      );
      if (objection) return { status: 'refused', reasonCodes: [objection], decision };
      return { status: 'forwarded', result: await server.callTool(tool.name, args), decision };
    }
  };
}

/** Shapes a gateway result as the `result` of an MCP `tools/call` response. */
export function toMcpToolResult(result: GatewayToolCallResult): unknown {
  if (result.status === 'forwarded') return result.result;
  const text =
    result.status === 'approval_required'
      ? `Tool call is waiting for approval by: ${result.approvers.join(', ') || 'an authorized approver'} (decision ${result.decision.decisionId}).`
      : `Tool call refused by policy: ${result.reasonCodes.join(', ') || 'no reason given'}.`;
  return { content: [{ type: 'text', text }], isError: true };
}
