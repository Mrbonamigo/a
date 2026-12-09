import { createHash } from 'crypto';
import { redactSensitiveData } from '../../../packages/security/src';
import { type McpGatewayOutcome } from './policy-client';

export interface McpGatewayActivityRecord {
  schemaVersion: 'aipc.mcp-gateway-activity.v1';
  eventId: string;
  occurredAt: string;
  policyName: string;
  policyVersion: string;
  agentName: string;
  toolName: string;
  server: string;
  gatewayDecision: string;
  ledgerEventCount: number;
  evidenceHash: string;
  redactedPayload: Record<string, unknown>;
}

export function buildGatewayActivityRecord(result: McpGatewayOutcome): McpGatewayActivityRecord {
  const last = result.ledgerEvents[result.ledgerEvents.length - 1];
  const redactedPayload = redactPayload({
    warnings: result.warnings,
    classification: result.classification,
    trustStatus: result.trustStatus,
    schemaTrustStatus: result.schemaTrustStatus,
    decisionId: 'trace' in result ? result.trace.decisionId : undefined,
    failClosed: 'failClosed' in result ? result.failClosed : false
  });
  return {
    schemaVersion: 'aipc.mcp-gateway-activity.v1',
    eventId: `mcp_evt_${sha256(JSON.stringify({ last, redactedPayload })).slice(0, 16)}`,
    occurredAt: last?.occurredAt ?? result.generatedAt,
    policyName: result.policyName,
    policyVersion: result.policyVersion,
    agentName: result.agentName,
    toolName: result.tool.name,
    server: result.tool.server,
    gatewayDecision: result.gatewayDecision,
    ledgerEventCount: result.ledgerEvents.length,
    evidenceHash: last?.evidenceHash ?? `sha256:${sha256(JSON.stringify(result))}`,
    redactedPayload
  };
}

export function summarizeGatewayActivity(records: McpGatewayActivityRecord[]) {
  return {
    schemaVersion: 'aipc.mcp-gateway-activity-summary.v1' as const,
    generatedAt: new Date().toISOString(),
    total: records.length,
    allowed: records.filter((item) => item.gatewayDecision === 'allow').length,
    denied: records.filter((item) => item.gatewayDecision === 'deny').length,
    approvalRequired: records.filter((item) => item.gatewayDecision === 'approval_required').length,
    tools: [...new Set(records.map((item) => item.toolName))].sort(),
    evidenceHash: `sha256:${sha256(JSON.stringify(records.map((item) => item.evidenceHash)))}`
  };
}

function redactPayload(payload: Record<string, unknown>): Record<string, unknown> {
  return redactSensitiveData(payload, { replacement: '[redacted]' });
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}
