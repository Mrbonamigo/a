// MCP gateway that asks the AIPC Node before a tool call reaches its server. The gateway
// holds no policy and makes no decision of its own: it forwards on `forward`, and on anything
// else (including a Node it cannot reach) the upstream server is never called.
import { NodeRequestError, type DecisionEnvelope, type NodeClient } from '../../../packages/node-client/src';

export interface UpstreamTool {
  name: string;
  inputSchema: unknown;
  description?: string;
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
  /** Reviewed schema hashes by `<server>/<tool>`, as returned in `toolSchemaHash` at review time. */
  reviewedToolSchemas?: Record<string, string>;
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

export interface NodeMcpGateway {
  callTool(call: GatewayToolCall): Promise<GatewayToolCallResult>;
}

export function createNodeMcpGateway(options: NodeMcpGatewayOptions): NodeMcpGateway {
  const servers = new Map(options.servers.map((server) => [server.name, server]));
  if (servers.size !== options.servers.length) throw new Error('MCP server names must be unique.');

  return {
    async callTool(call) {
      const server = servers.get(call.server);
      if (!server) return { status: 'refused', reasonCodes: [REASON_UNKNOWN_SERVER] };

      // The schema is read from the server for every call: a description or schema changed
      // after review is exactly what the decision must see.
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
          inputSchema: tool.inputSchema,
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
