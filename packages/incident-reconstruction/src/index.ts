import { createHash } from 'crypto';
import { type NormalizedManifest } from '../../aipl-ast/src';
import { type PdpDecisionEnvelope, type PdpLedgerEvent } from '../../pdp/src';
import { buildPolicyHash, buildTraceChain, type AipcTraceChain } from '../../otel-adapter/src/tracer';

export interface IncidentTimelineEvent {
  time: string;
  type: 'decision' | 'ledger' | 'policy_state' | 'evidence_bundle';
  label: string;
  requestId?: string;
  decisionId?: string;
  finalEffect?: 'allow' | 'deny';
  evidenceHash?: string;
  details: string[];
}

export interface IncidentReconstructionReport {
  schemaVersion: 'aipc.incident-reconstruction.v1';
  incidentId: string;
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  policyHash: string;
  privacyMode: 'forensic-redacted';
  rootCauseHints: string[];
  timeline: IncidentTimelineEvent[];
  traceChain: AipcTraceChain;
  evidenceReferences: Array<{ kind: string; id: string; hash?: string; redactionProfile: string }>;
  limitations: string[];
  recommendedReviewerPath: string[];
}

export interface IncidentReconstructionInput {
  incidentId?: string;
  manifest: NormalizedManifest;
  decisions: PdpDecisionEnvelope[];
  ledgerEvents?: PdpLedgerEvent[];
  evidenceBundleIds?: string[];
}

export function reconstructIncident(input: IncidentReconstructionInput): IncidentReconstructionReport {
  const ledgerEvents = input.ledgerEvents ?? [];
  const policyHash = buildPolicyHash(input.manifest);
  const traceChain = buildTraceChain(input.manifest, input.decisions, ledgerEvents);
  const incidentId = input.incidentId ?? `incident_${hashJson({ policyHash, decisions: input.decisions.map((item) => item.requestId) }).slice(0, 16)}`;
  const timeline: IncidentTimelineEvent[] = [
    {
      time: input.decisions[0]?.generatedAt ?? new Date().toISOString(),
      type: 'policy_state' as const,
      label: 'Policy state identified',
      evidenceHash: policyHash,
      details: [`Policy ${input.manifest.policyName}@${input.manifest.version} was active for reconstructed decisions.`]
    },
    ...input.decisions.map((decision): IncidentTimelineEvent => ({
      time: decision.generatedAt,
      type: 'decision',
      label: `Runtime decision ${decision.finalEffect}`,
      requestId: decision.requestId,
      decisionId: decision.trace.decisionId,
      finalEffect: decision.finalEffect,
      evidenceHash: `sha256:${hashJson({ decisionId: decision.trace.decisionId, finalEffect: decision.finalEffect, winningRules: decision.trace.winningRules })}`,
      details: [
        `Approval status: ${decision.trace.approvalSummary.status}`,
        `Winning rules: ${decision.trace.winningRules.join(', ') || 'none'}`,
        `Lifecycle allowed: ${decision.trace.lifecycleSummary.allowed}`
      ]
    })),
    ...ledgerEvents.map((event): IncidentTimelineEvent => ({
      time: event.occurredAt,
      type: 'ledger',
      label: event.type,
      requestId: event.requestId,
      decisionId: event.decisionId,
      finalEffect: event.finalEffect,
      evidenceHash: event.evidenceHash,
      details: [`Ledger event preserves evidence hash ${event.evidenceHash}.`]
    })),
    ...(input.evidenceBundleIds ?? []).map((id): IncidentTimelineEvent => ({
      time: new Date().toISOString(),
      type: 'evidence_bundle' as const,
      label: 'Evidence bundle referenced',
      evidenceHash: `sha256:${hashJson(id)}`,
      details: [`Evidence bundle ${id} referenced in reconstruction output.`]
    }))
  ].sort((a, b) => a.time.localeCompare(b.time));

  return {
    schemaVersion: 'aipc.incident-reconstruction.v1',
    incidentId,
    generatedAt: new Date().toISOString(),
    policyName: input.manifest.policyName,
    policyVersion: input.manifest.version,
    policyHash,
    privacyMode: 'forensic-redacted',
    rootCauseHints: buildRootCauseHints(input.decisions),
    timeline,
    traceChain,
    evidenceReferences: [
      { kind: 'policy', id: `${input.manifest.policyName}@${input.manifest.version}`, hash: policyHash, redactionProfile: 'metadata-only' },
      ...input.decisions.map((decision) => ({ kind: 'decision', id: decision.trace.decisionId, hash: `sha256:${hashJson(decision.trace)}`, redactionProfile: 'forensic-redacted' })),
      ...ledgerEvents.map((event) => ({ kind: 'ledger', id: event.requestId, hash: event.evidenceHash, redactionProfile: 'buyer-safe' }))
    ],
    limitations: [
      'This reconstruction is forensic evidence organization, not a legal conclusion.',
      'Raw prompts and raw runtime payloads are intentionally not exported in forensic-redacted mode.',
      'External SIEM/WORM/KMS binding remains buyer-environment integration work.'
    ],
    recommendedReviewerPath: [
      'Open policy state and hash.',
      'Review runtime decision timeline.',
      'Compare ledger evidence hashes.',
      'Export SIEM-ready events if the buyer wants SOC ingestion.',
      'Open buyer-safe evidence packet, not raw payloads.'
    ]
  };
}

export function renderIncidentReconstructionMarkdown(report: IncidentReconstructionReport): string {
  const rows = report.timeline.map((event) => `| ${event.time} | ${event.type} | ${event.label} | ${event.finalEffect ?? 'n/a'} | ${event.evidenceHash ?? 'n/a'} |`).join('\n');
  return `# Incident Reconstruction Report\n\nIncident: ${report.incidentId}\n\nPolicy: ${report.policyName}@${report.policyVersion}\n\nPolicy hash: ${report.policyHash}\n\nPrivacy mode: ${report.privacyMode}\n\n## Timeline\n\n| Time | Type | Label | Effect | Evidence |\n|---|---|---|---|---|\n${rows}\n\n## Root-cause hints\n\n${report.rootCauseHints.map((item) => `- ${item}`).join('\n')}\n\n## Limitations\n\n${report.limitations.map((item) => `- ${item}`).join('\n')}\n\n## Reviewer path\n\n${report.recommendedReviewerPath.map((item, index) => `${index + 1}. ${item}`).join('\n')}\n`;
}

function buildRootCauseHints(decisions: PdpDecisionEnvelope[]): string[] {
  const hints: string[] = [];
  if (decisions.some((decision) => decision.finalEffect === 'deny')) hints.push('At least one requested action was denied by policy, indicating active preventive enforcement rather than passive logging.');
  if (decisions.some((decision) => decision.trace.approvalSummary.status === 'missing')) hints.push('A required approval was missing for at least one matched rule.');
  if (decisions.some((decision) => decision.trace.winningRules.some((rule) => rule.toLowerCase().includes('code') || rule.toLowerCase().includes('pii') || rule.toLowerCase().includes('email')))) hints.push('High-risk tool/data class appears in the winning rule path.');
  if (decisions.some((decision) => !decision.trace.lifecycleSummary.allowed)) hints.push('Lifecycle state blocked at least one decision.');
  if (hints.length === 0) hints.push('No deny or missing-approval condition was found in the provided decision set; review policy target matching and upstream event capture.');
  return hints;
}

function hashJson(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}
