import { type AipcTraceChain, type AipcTraceEvent } from '../../otel-adapter/src/tracer';
import { redactSensitiveData } from '../../security/src';

export type SiemTarget = 'generic-jsonl' | 'splunk' | 'sentinel' | 'datadog';

export interface SiemEvent {
  schemaVersion: 'aipc.siem-event.v1';
  target: SiemTarget;
  time: string;
  eventType: string;
  requestId: string;
  traceId: string;
  decisionId?: string;
  policyName: string;
  policyVersion: string;
  policyHash: string;
  finalEffect?: 'allow' | 'deny';
  surface: string;
  severity: 'info' | 'warning' | 'error';
  redactionProfile: string;
  evidence: Record<string, string | undefined>;
  fields: Record<string, string | number | boolean>;
}

export interface SiemExportBundle {
  schemaVersion: 'aipc.siem-export-bundle.v1';
  generatedAt: string;
  target: SiemTarget;
  eventCount: number;
  contentType: 'application/jsonl' | 'application/json';
  redactionGuarantees: string[];
  content: string;
  sampleFields: string[];
}

export function buildSiemEvents(chain: AipcTraceChain, target: SiemTarget = 'generic-jsonl'): SiemEvent[] {
  return chain.events.map((event) => buildSiemEvent(event, target));
}

export function buildSiemEvent(event: AipcTraceEvent, target: SiemTarget = 'generic-jsonl'): SiemEvent {
  const finalEffect = event.finalEffect;
  const severity: SiemEvent['severity'] = finalEffect === 'deny' ? 'warning' : event.kind === 'incident.reconstruct' ? 'error' : 'info';
  return {
    schemaVersion: 'aipc.siem-event.v1',
    target,
    time: event.timestamp,
    eventType: normalizeEventType(event.kind, target),
    requestId: event.context.requestId,
    traceId: event.context.traceId,
    decisionId: event.context.decisionId,
    policyName: event.context.policyName,
    policyVersion: event.context.policyVersion,
    policyHash: event.context.policyHash,
    finalEffect,
    surface: event.context.surface,
    severity,
    redactionProfile: event.redactionProfile,
    evidence: redactSensitiveData(event.evidence),
    fields: redactSensitiveData(mapTargetFields(event, target, severity))
  };
}

export function exportSiemBundle(chain: AipcTraceChain, target: SiemTarget = 'generic-jsonl'): SiemExportBundle {
  const events = buildSiemEvents(chain, target);
  const contentType = target === 'generic-jsonl' || target === 'splunk' ? 'application/jsonl' : 'application/json';
  const content = contentType === 'application/jsonl'
    ? `${events.map((event) => JSON.stringify(event)).join('\n')}\n`
    : `${JSON.stringify({ events }, null, 2)}\n`;
  return {
    schemaVersion: 'aipc.siem-export-bundle.v1',
    generatedAt: new Date().toISOString(),
    target,
    eventCount: events.length,
    contentType,
    redactionGuarantees: [
      'No raw prompt is exported.',
      'No raw runtime payload is exported.',
      'Policy identity, hashes, trace ids, decision ids, and final effects are preserved for forensic linkage.',
      'Buyer SIEM binding remains a deployment integration responsibility, not a claimed production certification.'
    ],
    content,
    sampleFields: ['requestId', 'traceId', 'policyHash', 'policyVersion', 'finalEffect', 'surface', 'evidence.traceHash']
  };
}

export function renderSiemExportMarkdown(bundle: SiemExportBundle): string {
  return `# SIEM Export Sample\n\nTarget: ${bundle.target}\n\nEvents: ${bundle.eventCount}\n\nContent type: ${bundle.contentType}\n\n## Redaction guarantees\n\n${bundle.redactionGuarantees.map((item) => `- ${item}`).join('\n')}\n\n## Sample fields\n\n${bundle.sampleFields.map((item) => `- ${item}`).join('\n')}\n`;
}

function normalizeEventType(kind: string, target: SiemTarget): string {
  if (target === 'sentinel') return `AIPC_${kind.replace(/\./g, '_').toUpperCase()}`;
  if (target === 'datadog') return `aipc.${kind}`;
  if (target === 'splunk') return `aipc:${kind.replace(/\./g, ':')}`;
  return kind;
}

function mapTargetFields(event: AipcTraceEvent, target: SiemTarget, severity: SiemEvent['severity']): Record<string, string | number | boolean> {
  const common = {
    request_id: event.context.requestId,
    trace_id: event.context.traceId,
    policy_hash: event.context.policyHash,
    policy_name: event.context.policyName,
    policy_version: event.context.policyVersion,
    surface: event.context.surface,
    severity,
    final_effect: event.finalEffect ?? 'n/a'
  };
  if (target === 'splunk') {
    return { ...common, sourcetype: 'aipc:governance', source: 'aipc-control-plane' };
  }
  if (target === 'sentinel') {
    return { ...common, Category: 'AIPCGovernance', OperationName: event.kind, ResultType: event.finalEffect ?? 'none' };
  }
  if (target === 'datadog') {
    return { ...common, service: 'aipc-control-plane', ddsource: 'aipc', status: severity };
  }
  return common;
}
