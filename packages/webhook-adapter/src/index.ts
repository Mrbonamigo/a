import { createHash, createHmac, timingSafeEqual } from 'crypto';
import { NormalizedManifest } from '../../aipl-ast/src';
import { type PdpDecisionEnvelope, type PdpRuntime } from '../../pdp/src';
import { type RuntimeInput } from '../../runtime-js/src';

export interface WebhookMapping {
  actionPath?: string;
  resourcePath?: string;
  actorPath?: string;
  dataPath?: string;
  contextPath?: string;
  auditPath?: string;
  approvalsPath?: string;
}

export interface WebhookDecisionRequest {
  provider: string;
  eventType: string;
  payload: Record<string, unknown>;
  headers?: Record<string, string>;
  signature?: string;
  secret?: string;
  mapping?: WebhookMapping;
  /** Exact request body as received. Required for provider schemes (GitHub, Stripe, Slack), which sign raw bytes. */
  rawBody?: string;
  /** Sender timestamp in epoch seconds; falls back to the scheme's timestamp header. */
  timestamp?: string | number;
  /** Verifier clock in epoch seconds. Defaults to the system clock. */
  nowEpochSeconds?: number;
  /** Maximum accepted clock skew / replay window in seconds. Defaults to 300. */
  toleranceSeconds?: number;
}

export type WebhookSignatureScheme = 'aipc-hmac-sha256-v2' | 'github-hmac-sha256' | 'stripe-v1' | 'slack-v0';

export type WebhookSignatureReason =
  | 'verified'
  | 'not_configured'
  | 'missing_signature'
  | 'missing_timestamp'
  | 'missing_raw_body'
  | 'malformed_signature'
  | 'timestamp_outside_tolerance'
  | 'signature_mismatch';

export interface WebhookSignatureResult {
  verified: boolean | 'not_configured';
  scheme: WebhookSignatureScheme;
  reason: WebhookSignatureReason;
}

export const WEBHOOK_DEFAULT_TOLERANCE_SECONDS = 300;

export interface WebhookAdapterReport {
  schemaVersion: 'aipc.webhook-adapter.v1';
  policyName: string;
  policyVersion: string;
  provider: string;
  eventType: string;
  signatureVerified: boolean | 'not_configured';
  signature: WebhookSignatureResult;
  derivedInput: RuntimeInput;
  decision: PdpDecisionEnvelope;
  evidence: {
    payloadHash: string;
    headerHash: string;
    decisionId: string;
  };
}

export function deriveRuntimeInputFromWebhook(event: WebhookDecisionRequest): RuntimeInput {
  const mapping = event.mapping ?? {};
  return {
    action: String(readPath(event.payload, mapping.actionPath ?? 'action') ?? event.eventType),
    resource: String(readPath(event.payload, mapping.resourcePath ?? 'resource') ?? event.provider),
    actor: asRecord(readPath(event.payload, mapping.actorPath ?? 'actor')),
    data: asRecord(readPath(event.payload, mapping.dataPath ?? 'data')),
    context: {
      provider: event.provider,
      eventType: event.eventType,
      ...(asRecord(readPath(event.payload, mapping.contextPath ?? 'context')) ?? {})
    },
    audit: asRecord(readPath(event.payload, mapping.auditPath ?? 'audit')),
    approvals: asBooleanRecord(readPath(event.payload, mapping.approvalsPath ?? 'approvals'))
  };
}

export function evaluateWebhookWithPdp(runtime: PdpRuntime, event: WebhookDecisionRequest): WebhookAdapterReport {
  const derivedInput = deriveRuntimeInputFromWebhook(event);
  const signature = verifyWebhookSignatureDetailed(event);
  const evaluated = runtime.decide({ input: derivedInput, metadata: { provider: event.provider, eventType: event.eventType } });
  // A configured secret with a failing signature is never allowed through, whatever the policy says.
  // The policy trace is kept so reviewers can still see what the policy alone would have decided.
  const decision: PdpDecisionEnvelope = signature.verified === false
    ? {
        ...evaluated,
        finalEffect: 'deny',
        allow: false,
        deny: true,
        headers: { ...evaluated.headers, 'x-aipc-deny-reason': `webhook_signature_${signature.reason}` }
      }
    : evaluated;
  return {
    schemaVersion: 'aipc.webhook-adapter.v1',
    policyName: runtime.policyName,
    policyVersion: runtime.policyVersion,
    provider: event.provider,
    eventType: event.eventType,
    signatureVerified: signature.verified,
    signature,
    derivedInput,
    decision,
    evidence: {
      payloadHash: `sha256:${sha256(JSON.stringify(event.payload))}`,
      headerHash: `sha256:${sha256(JSON.stringify(event.headers ?? {}))}`,
      decisionId: decision.trace.decisionId
    }
  };
}

export function buildWebhookAdapterContract(manifest: NormalizedManifest): Record<string, unknown> {
  return {
    schemaVersion: 'aipc.webhook-adapter-contract.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    supportedProviders: ['generic', 'github', 'slack', 'stripe', 'mcp-gateway', 'custom-agent-runtime'],
    requiredFields: ['provider', 'eventType', 'payload'],
    signature: {
      algorithm: 'hmac-sha256',
      defaultScheme: {
        id: 'aipc-hmac-sha256-v2',
        signatureHeader: 'x-aipc-signature',
        signatureFormat: 'sha256=<hex>',
        timestampHeader: 'x-aipc-timestamp',
        signedContent: '<timestamp>.<raw body>'
      },
      providerSchemes: {
        github: { id: 'github-hmac-sha256', signatureHeader: 'x-hub-signature-256', signedContent: '<raw body>', replayProtection: 'deduplicate on x-github-delivery' },
        stripe: { id: 'stripe-v1', signatureHeader: 'stripe-signature', signedContent: '<t>.<raw body>' },
        slack: { id: 'slack-v0', signatureHeader: 'x-slack-signature', timestampHeader: 'x-slack-request-timestamp', signedContent: 'v0:<timestamp>:<raw body>' }
      },
      toleranceSeconds: WEBHOOK_DEFAULT_TOLERANCE_SECONDS,
      comparison: 'constant-time',
      behavior: 'verify when secret is configured; an invalid signature forces a deny decision; mark not_configured when no secret is set'
    },
    mappingDefaults: {
      actionPath: 'action',
      resourcePath: 'resource',
      actorPath: 'actor',
      dataPath: 'data',
      contextPath: 'context',
      auditPath: 'audit',
      approvalsPath: 'approvals'
    }
  };
}

export function verifyWebhookSignature(event: WebhookDecisionRequest): boolean | 'not_configured' {
  return verifyWebhookSignatureDetailed(event).verified;
}

export function verifyWebhookSignatureDetailed(event: WebhookDecisionRequest): WebhookSignatureResult {
  const scheme = schemeForProvider(event.provider);
  const fail = (reason: WebhookSignatureReason): WebhookSignatureResult => ({ verified: false, scheme, reason });
  if (!event.secret) return { verified: 'not_configured', scheme, reason: 'not_configured' };

  const now = event.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = event.toleranceSeconds ?? WEBHOOK_DEFAULT_TOLERANCE_SECONDS;
  const withinTolerance = (timestamp: number) => Math.abs(now - timestamp) <= tolerance;

  if (scheme === 'github-hmac-sha256') {
    const header = event.signature ?? readHeader(event, 'x-hub-signature-256');
    if (!header) return fail('missing_signature');
    if (event.rawBody === undefined) return fail('missing_raw_body');
    const received = stripPrefix(header, 'sha256=');
    if (received === undefined) return fail('malformed_signature');
    return compare(hmacHex(event.secret, event.rawBody), received) ? ok(scheme) : fail('signature_mismatch');
  }

  if (scheme === 'stripe-v1') {
    const header = event.signature ?? readHeader(event, 'stripe-signature');
    if (!header) return fail('missing_signature');
    if (event.rawBody === undefined) return fail('missing_raw_body');
    const parts = header.split(',').map((part) => part.trim().split('='));
    const timestamp = parseEpoch(parts.find(([key]) => key === 't')?.[1]);
    const candidates = parts.filter(([key, value]) => key === 'v1' && value).map(([, value]) => value);
    if (timestamp === undefined) return fail('missing_timestamp');
    if (candidates.length === 0) return fail('malformed_signature');
    if (!withinTolerance(timestamp)) return fail('timestamp_outside_tolerance');
    const expected = hmacHex(event.secret, `${timestamp}.${event.rawBody}`);
    return candidates.some((candidate) => compare(expected, candidate)) ? ok(scheme) : fail('signature_mismatch');
  }

  if (scheme === 'slack-v0') {
    const header = event.signature ?? readHeader(event, 'x-slack-signature');
    if (!header) return fail('missing_signature');
    if (event.rawBody === undefined) return fail('missing_raw_body');
    const timestamp = parseEpoch(event.timestamp ?? readHeader(event, 'x-slack-request-timestamp'));
    if (timestamp === undefined) return fail('missing_timestamp');
    const received = stripPrefix(header, 'v0=');
    if (received === undefined) return fail('malformed_signature');
    if (!withinTolerance(timestamp)) return fail('timestamp_outside_tolerance');
    return compare(hmacHex(event.secret, `v0:${timestamp}:${event.rawBody}`), received) ? ok(scheme) : fail('signature_mismatch');
  }

  const header = event.signature ?? readHeader(event, 'x-aipc-signature');
  if (!header) return fail('missing_signature');
  const timestamp = parseEpoch(event.timestamp ?? readHeader(event, 'x-aipc-timestamp'));
  if (timestamp === undefined) return fail('missing_timestamp');
  const received = stripPrefix(header, 'sha256=') ?? header;
  if (!withinTolerance(timestamp)) return fail('timestamp_outside_tolerance');
  return compare(signAipcWebhook(event.secret, timestamp, webhookBody(event)), received) ? ok(scheme) : fail('signature_mismatch');
}

/** Produces the x-aipc-signature value (without the sha256= prefix) for the default scheme. */
export function signAipcWebhook(secret: string, timestampEpochSeconds: number, rawBody: string): string {
  return hmacHex(secret, `${timestampEpochSeconds}.${rawBody}`);
}

function webhookBody(event: WebhookDecisionRequest): string {
  return event.rawBody ?? JSON.stringify(event.payload);
}

function schemeForProvider(provider: string): WebhookSignatureScheme {
  switch (provider.toLowerCase()) {
    case 'github': return 'github-hmac-sha256';
    case 'stripe': return 'stripe-v1';
    case 'slack': return 'slack-v0';
    default: return 'aipc-hmac-sha256-v2';
  }
}

function ok(scheme: WebhookSignatureScheme): WebhookSignatureResult {
  return { verified: true, scheme, reason: 'verified' };
}

function readHeader(event: WebhookDecisionRequest, name: string): string | undefined {
  if (!event.headers) return undefined;
  const match = Object.keys(event.headers).find((key) => key.toLowerCase() === name);
  return match === undefined ? undefined : event.headers[match];
}

function stripPrefix(value: string, prefix: string): string | undefined {
  return value.startsWith(prefix) ? value.slice(prefix.length) : undefined;
}

function parseEpoch(value: string | number | undefined): number | undefined {
  if (value === undefined || value === '') return undefined;
  const parsed = typeof value === 'number' ? value : Number(value);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function hmacHex(secret: string, content: string): string {
  return createHmac('sha256', secret).update(content, 'utf8').digest('hex');
}

function compare(expectedHex: string, receivedHex: string): boolean {
  if (!/^[0-9a-f]+$/i.test(receivedHex)) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const received = Buffer.from(receivedHex.toLowerCase(), 'hex');
  return expected.length === received.length && timingSafeEqual(expected, received);
}

function readPath(root: Record<string, unknown>, path: string): unknown {
  let current: unknown = root;
  for (const segment of path.split('.').filter(Boolean)) {
    if (!current || typeof current !== 'object' || !(segment in (current as Record<string, unknown>))) return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function asBooleanRecord(value: unknown): Record<string, boolean> | undefined {
  const record = asRecord(value);
  if (!record) return undefined;
  return Object.fromEntries(Object.entries(record).map(([key, val]) => [key, Boolean(val)]));
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}
