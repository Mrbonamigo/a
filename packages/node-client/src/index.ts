// Client for the AIPC Node (Rust). TypeScript code does not evaluate policies: it asks the
// Node, which holds the one evaluator, and acts on the signed decision it gets back.

export interface NodeClientOptions {
  /** Base URL of the Node, e.g. https://node.internal:8443 */
  baseUrl: string;
  /** Session token of this client (role `enforcement_gateway` for tool calls). */
  token: string;
  /** Per-request timeout. Default 5000 ms. */
  timeoutMs?: number;
  /** Allow http:// to a host that is not loopback. Off by default. */
  allowInsecureTransport?: boolean;
  fetch?: typeof fetch;
}

export type DecisionEffect = 'permit' | 'forbid' | 'defer' | 'quarantine' | 'transform' | 'rate_limited';

export interface DecisionObligation {
  kind: string;
  roles?: string[];
  level?: string;
  [key: string]: unknown;
}

/** The signed decision envelope, as issued by the Node. Kept opaque beyond what clients act on. */
export interface DecisionEnvelope {
  decisionId: string;
  effect: DecisionEffect;
  reasonCodes: string[];
  obligations: DecisionObligation[];
  toolSchemaHash: string;
  signatureScheme: string;
  [key: string]: unknown;
}

export interface McpToolCall {
  policyId: string;
  expectedPolicyHash?: string;
  charterId: string;
  principalId: string;
  server: string;
  tool: string;
  arguments?: Record<string, unknown>;
  /** The tool exactly as the server lists it now in `tools/list` (name, description, inputSchema, ...). */
  toolDefinition: Record<string, unknown>;
  /** `toolDefinitionHash` of the definition that was reviewed; the Node computes whether the current one matches. */
  reviewedToolSchemaHash?: string;
  /** Stable id of this call; a retry with the same id returns the same decision. */
  callId: string;
  resource?: string;
  context?: Record<string, unknown>;
  resourceAttributes?: Record<string, unknown>;
}

export interface McpToolCallDecision {
  outcome: 'forward' | 'await_approval' | 'refuse';
  action: string;
  resource: string;
  toolSchemaHash: string;
  decision: DecisionEnvelope;
  selfCheck: Record<string, unknown>;
}

export * from './canonical.js';
export * from './verify.js';

export interface DecisionKeys {
  signerId: string;
  signatureScheme: string;
  activeKeyIds?: string[];
  trust: unknown;
}

export class NodeRequestError extends Error {
  constructor(message: string, readonly status: number | undefined, readonly body: unknown) {
    super(message);
    this.name = 'NodeRequestError';
  }
}

export interface NodeClient {
  decideMcpToolCall(call: McpToolCall): Promise<McpToolCallDecision>;
  decisionKeys(): Promise<DecisionKeys>;
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

export function createNodeClient(options: NodeClientOptions): NodeClient {
  const base = new URL(options.baseUrl);
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && (LOOPBACK.has(base.hostname) || options.allowInsecureTransport === true))) {
    // The session token and every tool-call argument travel on this connection.
    throw new Error(`AIPC Node URL must use https (plain http is accepted only for loopback): ${base.origin}`);
  }
  if (!options.token) throw new Error('AIPC Node session token is required.');
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;

  async function request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    let response: Response;
    try {
      response = await doFetch(new URL(path, base), {
        method,
        headers: { authorization: `Bearer ${options.token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
        redirect: 'error'
      });
    } catch (error) {
      throw new NodeRequestError(`AIPC Node is unreachable: ${error instanceof Error ? error.message : String(error)}`, undefined, undefined);
    }
    const text = await response.text();
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      throw new NodeRequestError(`AIPC Node answered ${response.status} with a body that is not JSON.`, response.status, text.slice(0, 500));
    }
    if (!response.ok) throw new NodeRequestError(`AIPC Node refused ${method} ${path} with ${response.status}.`, response.status, parsed);
    return parsed as T;
  }

  return {
    async decideMcpToolCall(call) {
      const answer = await request<McpToolCallDecision>('POST', '/v2/mcp/tool-calls', call);
      // Anything that is not a well-formed answer is treated as no answer at all.
      if (!answer || !['forward', 'await_approval', 'refuse'].includes(answer.outcome) || typeof answer.decision?.decisionId !== 'string') {
        throw new NodeRequestError('AIPC Node returned a malformed tool-call decision.', 201, answer);
      }
      return answer;
    },
    decisionKeys() {
      return request<DecisionKeys>('GET', '/v2/decision-keys');
    }
  };
}
