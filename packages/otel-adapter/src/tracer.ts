import { createHash } from 'crypto';
import { type NormalizedManifest } from '../../aipl-ast/src';
import { type DecisionTrace, type RuntimeInput } from '../../runtime-js/src';
import { type PdpDecisionEnvelope, type PdpLedgerEvent } from '../../pdp/src';
import { redactSensitiveData, redactSensitiveString } from '../../security/src';

export type AipcTraceSurface = 'api' | 'pdp' | 'mcp-gateway' | 'k8s-admission' | 'webhook-adapter' | 'evidence-room' | 'demo-trilogy';
export type AipcTraceEventKind = 'policy.compile' | 'plan.create' | 'plan.apply' | 'runtime.decision' | 'mcp.tool_call' | 'evidence.export' | 'incident.reconstruct';

export interface AipcTraceContext {
  schemaVersion: 'aipc.trace-context.v1';
  requestId: string;
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  decisionId?: string;
  policyName: string;
  policyVersion: string;
  policyHash: string;
  surface: AipcTraceSurface;
  generatedAt: string;
}

export interface AipcTraceEvent {
  schemaVersion: 'aipc.trace-event.v1';
  kind: AipcTraceEventKind;
  timestamp: string;
  context: AipcTraceContext;
  finalEffect?: 'allow' | 'deny';
  approvalStatus?: string;
  redactionProfile: 'forensic-redacted' | 'internal-safe' | 'buyer-safe';
  attributes: Record<string, string | number | boolean>;
  evidence: {
    inputHash?: string;
    traceHash?: string;
    ledgerHash?: string;
    artifactHash?: string;
  };
}

export interface AipcTraceChain {
  schemaVersion: 'aipc.trace-chain.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  policyHash: string;
  rootTraceId: string;
  events: AipcTraceEvent[];
  propagationHeaders: Record<string, string>;
  privacyMode: 'raw-input-never-exported' | 'internal-safe';
  buyerReviewNotes: string[];
}

export interface TraceBuildOptions {
  requestId?: string;
  parentSpanId?: string;
  surface?: AipcTraceSurface;
  generatedAt?: string;
  policyHash?: string;
}

export function buildPolicyHash(manifest: NormalizedManifest): string {
  return `sha256:${hashJson({ policyName: manifest.policyName, version: manifest.version, rules: manifest.rules, lifecycle: manifest.lifecycle })}`;
}

export function buildTraceContext(manifest: NormalizedManifest, options: TraceBuildOptions = {}): AipcTraceContext {
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const policyHash = options.policyHash ?? buildPolicyHash(manifest);
  const requestId = options.requestId ?? `req_${hashJson({ policyHash, generatedAt }).slice(0, 16)}`;
  const traceId = hashHex(`${requestId}:${policyHash}`).slice(0, 32).padEnd(32, '0');
  const spanId = hashHex(`${traceId}:${options.surface ?? 'pdp'}:${generatedAt}`).slice(0, 16).padEnd(16, '0');
  return {
    schemaVersion: 'aipc.trace-context.v1',
    requestId,
    traceId,
    spanId,
    parentSpanId: options.parentSpanId,
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    policyHash,
    surface: options.surface ?? 'pdp',
    generatedAt
  };
}

export function buildDecisionTraceEvent(manifest: NormalizedManifest, decision: PdpDecisionEnvelope, surface: AipcTraceSurface = 'pdp'): AipcTraceEvent {
  const context = buildTraceContext(manifest, {
    requestId: decision.requestId,
    generatedAt: decision.generatedAt,
    surface
  });
  context.decisionId = decision.trace.decisionId;
  return {
    schemaVersion: 'aipc.trace-event.v1',
    kind: surface === 'mcp-gateway' ? 'mcp.tool_call' : 'runtime.decision',
    timestamp: decision.generatedAt,
    context,
    finalEffect: decision.finalEffect,
    approvalStatus: decision.trace.approvalSummary.status,
    redactionProfile: 'forensic-redacted',
    attributes: redactSensitiveData({
      'aipc.final_effect': decision.finalEffect,
      'aipc.fail_mode': decision.failMode,
      'aipc.cached': decision.cached,
      'aipc.rule.match_count': decision.trace.traces.filter((item) => item.matched).length,
      'aipc.winning_rule_count': decision.trace.winningRules.length,
      'aipc.lifecycle.allowed': decision.trace.lifecycleSummary.allowed
    }),
    evidence: {
      inputHash: `sha256:${hashJson(decision.trace.input)}`,
      traceHash: `sha256:${hashJson(redactDecisionTrace(decision.trace))}`
    }
  };
}

export function buildLedgerTraceEvent(manifest: NormalizedManifest, event: PdpLedgerEvent, parent?: AipcTraceContext): AipcTraceEvent {
  const context = buildTraceContext(manifest, {
    requestId: event.requestId,
    generatedAt: event.occurredAt,
    parentSpanId: parent?.spanId,
    surface: 'evidence-room'
  });
  context.decisionId = event.decisionId;
  return {
    schemaVersion: 'aipc.trace-event.v1',
    kind: 'evidence.export',
    timestamp: event.occurredAt,
    context,
    finalEffect: event.finalEffect,
    redactionProfile: 'buyer-safe',
    attributes: {
      'aipc.ledger.type': event.type,
      'aipc.ledger.has_decision': Boolean(event.decisionId),
      'aipc.evidence.hash_present': Boolean(event.evidenceHash)
    },
    evidence: {
      ledgerHash: event.evidenceHash
    }
  };
}

export function buildTraceChain(manifest: NormalizedManifest, decisions: PdpDecisionEnvelope[], ledgerEvents: PdpLedgerEvent[] = []): AipcTraceChain {
  const decisionEvents = decisions.map((decision) => buildDecisionTraceEvent(manifest, decision));
  const ledgerTraceEvents = ledgerEvents.map((event, index) => buildLedgerTraceEvent(manifest, event, decisionEvents[index]?.context));
  const events = [...decisionEvents, ...ledgerTraceEvents].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const root = events[0]?.context ?? buildTraceContext(manifest, { surface: 'api' });
  return {
    schemaVersion: 'aipc.trace-chain.v1',
    generatedAt: new Date().toISOString(),
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    policyHash: root.policyHash,
    rootTraceId: root.traceId,
    events,
    propagationHeaders: {
      'x-aipc-request-id': root.requestId,
      'x-aipc-trace-id': root.traceId,
      'x-aipc-policy-hash': root.policyHash,
      'x-aipc-policy-version': manifest.version
    },
    privacyMode: 'raw-input-never-exported',
    buyerReviewNotes: [
      'Trace events preserve hashes and policy identity instead of exporting raw prompts or raw runtime payloads.',
      'Trace IDs connect API, PDP, MCP gateway, ledger, evidence export, and incident reconstruction outputs.',
      'This is OpenTelemetry-compatible evidence structure, not a claim of deployed buyer SIEM integration.'
    ]
  };
}

export function redactRuntimeInput(input: RuntimeInput): Record<string, unknown> {
  return {
    action: redactSensitiveString(input.action),
    resource: hashText(input.resource),
    actor: redactObject(input.actor),
    data: redactObject(input.data),
    context: redactObject(input.context),
    audit: input.audit,
    approvals: input.approvals ? Object.keys(input.approvals).sort() : undefined,
    approvalTokenIds: input.approvalTokens ? input.approvalTokens.map((t) => t.approvalId).sort() : undefined
  };
}

export function redactDecisionTrace(trace: DecisionTrace): Omit<DecisionTrace, 'input' | 'explanation'> & { explanation: string; input: ReturnType<typeof redactRuntimeInput> } {
  return {
    ...trace,
    explanation: redactSensitiveString(trace.explanation),
    input: redactRuntimeInput(trace.input)
  };
}

export function renderTraceChainMarkdown(chain: AipcTraceChain): string {
  const rows = chain.events.map((event) => `| ${event.timestamp} | ${event.kind} | ${event.context.surface} | ${event.finalEffect ?? 'n/a'} | ${event.context.traceId} |`).join('\n');
  return `# AIPC Trace Chain\n\nPolicy: ${chain.policyName}@${chain.policyVersion}\n\nPolicy hash: ${chain.policyHash}\n\nPrivacy mode: ${chain.privacyMode}\n\n| Time | Kind | Surface | Effect | Trace ID |\n|---|---|---|---|---|\n${rows}\n\n## Buyer review notes\n\n${chain.buyerReviewNotes.map((item) => `- ${item}`).join('\n')}\n`;
}

export function redactObject<T extends Record<string, unknown> | undefined>(value: T): T {
  if (!value) return value;
  return redactSensitiveData(value, {
    extraKeyPattern: /payload/i,
    replacement: '[redacted]',
    hashLongStringsOver: 80
  });
}

function hashJson(value: unknown): string {
  return hashHex(JSON.stringify(value));
}

function hashText(value: string): string {
  return `sha256:${hashHex(value)}`;
}

function hashHex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
