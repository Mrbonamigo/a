import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { createHash } from 'crypto';
import { ComplianceReport, NormalizedManifest } from '../../aipl-ast/src';
import { DecisionTrace, RuntimeInput } from '../../runtime-js/src';

export type AccountabilityEventType =
  | 'AI_DECISION_RECORDED'
  | 'POLICY_EVALUATED'
  | 'HUMAN_OVERRIDE_APPLIED'
  | 'MODEL_VERSION_CHANGED'
  | 'HIGH_RISK_USE_TRIGGERED'
  | 'INCIDENT_OPENED'
  | 'INCIDENT_CLOSED'
  | 'EVIDENCE_ATTACHED'
  | 'REMEDIATION_ACCEPTED'
  | 'DECISION_RECONSTRUCTED'
  | 'CONTROL_FAILURE_DETECTED'
  | 'ACCOUNTABILITY_ASSIGNED'
  | 'REDACTION_APPLIED'
  | 'PROOF_BUNDLE_EXPORTED'
  | 'LEDGER_VERIFICATION_FAILED';

export type AccountabilityRiskClass = 'low' | 'medium' | 'high' | 'critical' | 'unknown';
export type PayloadDisclosureMode = 'full' | 'redacted';
export type LedgerVerificationStatus = 'clean' | 'tampered';

export interface EvidenceDescriptor {
  evidenceId: string;
  kind: 'decision_trace' | 'compliance_report' | 'manifest' | 'model_card' | 'dataset' | 'ticket' | 'approval' | 'attachment' | 'other';
  label: string;
  uri?: string;
  hash?: string;
  redacted?: boolean;
  metadata?: Record<string, unknown>;
}

export interface RedactionPolicy {
  mode: PayloadDisclosureMode;
  redactedPaths: string[];
  replacement: string;
}

export interface LedgerActorContext {
  actor: string;
  humanResponsible?: string;
  systemOwner?: string;
  systemDepartment?: string;
}

export interface LedgerDecisionContext {
  decisionId?: string;
  incidentId?: string;
  systemId: string;
  modelId?: string;
  modelVersion?: string;
  policyName?: string;
  policyVersion?: string;
  promptPolicyPackVersion?: string;
  riskClass?: AccountabilityRiskClass;
}

export interface AppendLedgerEventInput extends LedgerActorContext, LedgerDecisionContext {
  type: AccountabilityEventType;
  occurredAt?: string;
  payload?: Record<string, unknown>;
  evidence?: EvidenceDescriptor[];
  evidenceHash?: string;
  sourceObject?: unknown;
  sourceObjectHash?: string;
  redactionPaths?: string[];
  disclosureMode?: PayloadDisclosureMode;
}

export interface AccountabilityEvent {
  schemaVersion: 'aipc.accountability-event.v0.1';
  eventId: string;
  type: AccountabilityEventType;
  occurredAt: string;
  sequence: number;
  actor: string;
  humanResponsible?: string;
  systemOwner?: string;
  systemDepartment?: string;
  systemId: string;
  modelId?: string;
  modelVersion?: string;
  policyName?: string;
  policyVersion?: string;
  promptPolicyPackVersion?: string;
  riskClass: AccountabilityRiskClass;
  decisionId?: string;
  incidentId?: string;
  evidenceHash: string;
  sourceObjectHash: string;
  payloadHash: string;
  redactedPayloadHash?: string;
  previousEventHash?: string;
  previousSystemHash?: string;
  previousDecisionHash?: string;
  previousIncidentHash?: string;
  eventHash: string;
  ledgerScope: {
    globalSequence: number;
    systemSequence: number;
    decisionSequence?: number;
    incidentSequence?: number;
  };
  redaction: RedactionPolicy;
  evidence: EvidenceDescriptor[];
  payload: Record<string, unknown>;
}

export interface AccountabilityLedgerIndex {
  schemaVersion: 'aipc.accountability-ledger.v0.1';
  createdAt: string;
  updatedAt: string;
  latestSequence: number;
  latestEventHash?: string;
  systemHeads: Record<string, { latestHash: string; sequence: number; eventCount: number }>;
  decisionHeads: Record<string, { latestHash: string; sequence: number; eventCount: number; systemId: string }>;
  incidentHeads: Record<string, { latestHash: string; sequence: number; eventCount: number; decisionId?: string; status: 'open' | 'closed' }>;
}

export interface DecisionLedgerRecordInput extends LedgerActorContext {
  manifest: NormalizedManifest;
  complianceReport?: ComplianceReport;
  decisionTrace: DecisionTrace;
  systemId: string;
  modelId?: string;
  modelVersion?: string;
  promptPolicyPackVersion?: string;
  riskClass?: AccountabilityRiskClass;
  evidence?: EvidenceDescriptor[];
  redactionPaths?: string[];
  sourceObject?: unknown;
}

export interface LedgerVerificationViolation {
  sequence?: number;
  eventId?: string;
  code: string;
  message: string;
}

export interface LedgerVerificationReport {
  schemaVersion: 'aipc.ledger-verification.v0.1';
  generatedAt: string;
  status: LedgerVerificationStatus;
  ledgerDir: string;
  eventCount: number;
  verifiedEventCount: number;
  latestSequence: number;
  latestEventHash?: string;
  systemHeads: AccountabilityLedgerIndex['systemHeads'];
  decisionHeads: AccountabilityLedgerIndex['decisionHeads'];
  incidentHeads: AccountabilityLedgerIndex['incidentHeads'];
  violations: LedgerVerificationViolation[];
}

export interface ProofBundleSelector {
  decisionId?: string;
  incidentId?: string;
  systemId?: string;
  eventId?: string;
}

export interface AccountabilityProofBundle {
  schemaVersion: 'aipc.accountability-proof-bundle.v0.1';
  generatedAt: string;
  selector: ProofBundleSelector;
  verification: LedgerVerificationReport;
  events: AccountabilityEvent[];
  chainSummary: {
    eventCount: number;
    firstSequence?: number;
    lastSequence?: number;
    firstEventHash?: string;
    lastEventHash?: string;
    systems: string[];
    decisions: string[];
    incidents: string[];
  };
  evidenceSummary: {
    evidenceCount: number;
    evidenceHashes: string[];
    redactedEventCount: number;
  };
  reviewNotes: string[];
}

export interface IncidentOpenInput extends LedgerActorContext {
  decisionId: string;
  systemId: string;
  incidentId?: string;
  modelId?: string;
  modelVersion?: string;
  policyName?: string;
  policyVersion?: string;
  riskClass?: AccountabilityRiskClass;
  reason: string;
  severity?: AccountabilityRiskClass;
  evidence?: EvidenceDescriptor[];
}

export interface IncidentCloseInput extends LedgerActorContext {
  incidentId: string;
  decisionId?: string;
  systemId: string;
  reason: string;
  remediation?: string;
  acceptedBy?: string;
  riskClass?: AccountabilityRiskClass;
}

export interface IncidentReconstructionReport {
  schemaVersion: 'aipc.incident-reconstruction.v0.1';
  generatedAt: string;
  incidentId: string;
  decisionId?: string;
  status: 'open' | 'closed' | 'unknown';
  policyState?: {
    policyName?: string;
    policyVersion?: string;
    promptPolicyPackVersion?: string;
  };
  modelState?: {
    systemId?: string;
    modelId?: string;
    modelVersion?: string;
  };
  decisionState?: {
    finalEffect?: string;
    decisionMode?: string;
    explanation?: string;
    approvalsUsed: string[];
    lifecycleAllowed?: boolean;
    inputSnapshot?: RuntimeInput;
  };
  accountabilityMap: Array<{
    actor: string;
    role: 'event_actor' | 'human_responsible' | 'system_owner' | 'accepted_by';
    eventIds: string[];
  }>;
  controlFailureMatrix: Array<{
    control: string;
    expected?: string;
    actual?: string;
    failedAtEventId: string;
    severity: AccountabilityRiskClass;
    details?: string;
  }>;
  timeline: Array<{
    sequence: number;
    occurredAt: string;
    type: AccountabilityEventType;
    actor: string;
    eventHash: string;
    summary: string;
  }>;
  evidencePacket: AccountabilityProofBundle;
  legalReviewPacket: {
    purpose: string;
    nonLegalDisclaimer: string;
    questionsAnswered: string[];
    unresolvedQuestions: string[];
  };
}

export function readLedgerIndex(ledgerDir: string): AccountabilityLedgerIndex {
  const root = resolve(ledgerDir);
  const indexPath = join(root, 'index.json');
  if (!existsSync(indexPath)) {
    const now = new Date().toISOString();
    return {
      schemaVersion: 'aipc.accountability-ledger.v0.1',
      createdAt: now,
      updatedAt: now,
      latestSequence: 0,
      systemHeads: {},
      decisionHeads: {},
      incidentHeads: {}
    };
  }
  return JSON.parse(readFileSync(indexPath, 'utf8')) as AccountabilityLedgerIndex;
}

export function appendLedgerEvent(ledgerDir: string, input: AppendLedgerEventInput): AccountabilityEvent {
  const root = resolve(ledgerDir);
  const eventsDir = join(root, 'events');
  mkdirSync(eventsDir, { recursive: true });

  const index = readLedgerIndex(root);
  const occurredAt = input.occurredAt ?? new Date().toISOString();
  const sequence = index.latestSequence + 1;
  const systemId = input.systemId || 'unknown-system';
  const decisionId = input.decisionId;
  const incidentId = input.incidentId;
  const redactionPaths = [...new Set(input.redactionPaths ?? [])].sort();
  const disclosureMode: PayloadDisclosureMode = redactionPaths.length > 0 || input.disclosureMode === 'redacted' ? 'redacted' : 'full';
  const sourcePayload = input.payload ?? {};
  const redactedPayload = disclosureMode === 'redacted' ? redactObject(sourcePayload, redactionPaths) : sourcePayload;
  const payloadHash = sha256(canonicalJson(sourcePayload));
  const redactedPayloadHash = disclosureMode === 'redacted' ? sha256(canonicalJson(redactedPayload)) : undefined;
  const evidence = normalizeEvidence(input.evidence ?? []);
  const evidenceHash = input.evidenceHash ?? sha256(canonicalJson(evidence));
  const sourceObjectHash = input.sourceObjectHash ?? sha256(canonicalJson(input.sourceObject ?? sourcePayload));
  const previousEventHash = index.latestEventHash;
  const previousSystemHash = index.systemHeads[systemId]?.latestHash;
  const previousDecisionHash = decisionId ? index.decisionHeads[decisionId]?.latestHash : undefined;
  const previousIncidentHash = incidentId ? index.incidentHeads[incidentId]?.latestHash : undefined;
  const systemSequence = (index.systemHeads[systemId]?.eventCount ?? 0) + 1;
  const decisionSequence = decisionId ? (index.decisionHeads[decisionId]?.eventCount ?? 0) + 1 : undefined;
  const incidentSequence = incidentId ? (index.incidentHeads[incidentId]?.eventCount ?? 0) + 1 : undefined;

  const eventWithoutHash = {
    schemaVersion: 'aipc.accountability-event.v0.1' as const,
    eventId: buildEventId(input.type, systemId, decisionId, incidentId, sequence, occurredAt),
    type: input.type,
    occurredAt,
    sequence,
    actor: input.actor || 'system',
    humanResponsible: cleanOptional(input.humanResponsible),
    systemOwner: cleanOptional(input.systemOwner),
    systemDepartment: cleanOptional(input.systemDepartment),
    systemId,
    modelId: cleanOptional(input.modelId),
    modelVersion: cleanOptional(input.modelVersion),
    policyName: cleanOptional(input.policyName),
    policyVersion: cleanOptional(input.policyVersion),
    promptPolicyPackVersion: cleanOptional(input.promptPolicyPackVersion),
    riskClass: input.riskClass ?? 'unknown',
    decisionId: cleanOptional(decisionId),
    incidentId: cleanOptional(incidentId),
    evidenceHash,
    sourceObjectHash,
    payloadHash,
    redactedPayloadHash,
    previousEventHash,
    previousSystemHash,
    previousDecisionHash,
    previousIncidentHash,
    ledgerScope: {
      globalSequence: sequence,
      systemSequence,
      decisionSequence,
      incidentSequence
    },
    redaction: {
      mode: disclosureMode,
      redactedPaths: redactionPaths,
      replacement: '[REDACTED]'
    },
    evidence,
    payload: redactedPayload as Record<string, unknown>
  };

  const event: AccountabilityEvent = {
    ...eventWithoutHash,
    eventHash: sha256(canonicalJson(eventWithoutHash))
  };

  writeFileSync(join(eventsDir, eventFileName(event)), `${JSON.stringify(event, null, 2)}\n`, 'utf8');
  appendFileSync(join(root, 'events.ndjson'), `${JSON.stringify(event)}\n`, 'utf8');

  index.updatedAt = occurredAt;
  index.latestSequence = sequence;
  index.latestEventHash = event.eventHash;
  index.systemHeads[systemId] = { latestHash: event.eventHash, sequence, eventCount: systemSequence };
  if (decisionId) {
    index.decisionHeads[decisionId] = { latestHash: event.eventHash, sequence, eventCount: decisionSequence ?? 1, systemId };
  }
  if (incidentId) {
    index.incidentHeads[incidentId] = {
      latestHash: event.eventHash,
      sequence,
      eventCount: incidentSequence ?? 1,
      decisionId,
      status: input.type === 'INCIDENT_CLOSED' || input.type === 'REMEDIATION_ACCEPTED' ? 'closed' : (index.incidentHeads[incidentId]?.status ?? 'open')
    };
  }
  writeFileSync(join(root, 'index.json'), `${JSON.stringify(index, null, 2)}\n`, 'utf8');
  return event;
}

export function recordDecisionToLedger(ledgerDir: string, input: DecisionLedgerRecordInput): { primaryEvent: AccountabilityEvent; relatedEvents: AccountabilityEvent[] } {
  const riskClass = input.riskClass ?? inferRiskClass(input.decisionTrace);
  const evidence = normalizeEvidence([
    ...(input.evidence ?? []),
    {
      evidenceId: `${input.decisionTrace.decisionId}:trace`,
      kind: 'decision_trace',
      label: 'AIPC runtime decision trace',
      hash: sha256(canonicalJson(input.decisionTrace)),
      redacted: Boolean(input.redactionPaths?.length)
    },
    ...(input.complianceReport ? [{
      evidenceId: `${input.manifest.policyName}@${input.manifest.version}:compliance`,
      kind: 'compliance_report' as const,
      label: 'AIPC compliance control coverage report',
      hash: sha256(canonicalJson(input.complianceReport)),
      redacted: false
    }] : []),
    {
      evidenceId: `${input.manifest.policyName}@${input.manifest.version}:manifest`,
      kind: 'manifest',
      label: 'Compiled AIPC policy manifest active at decision time',
      hash: sha256(canonicalJson(input.manifest)),
      redacted: false
    }
  ]);

  const common = {
    actor: input.actor,
    humanResponsible: input.humanResponsible,
    systemOwner: input.systemOwner,
    systemDepartment: input.systemDepartment,
    systemId: input.systemId,
    modelId: input.modelId,
    modelVersion: input.modelVersion,
    policyName: input.manifest.policyName,
    policyVersion: input.manifest.version,
    promptPolicyPackVersion: input.promptPolicyPackVersion,
    riskClass,
    decisionId: input.decisionTrace.decisionId,
    evidence,
    sourceObject: input.sourceObject ?? input.decisionTrace,
    redactionPaths: input.redactionPaths
  };

  const primaryEvent = appendLedgerEvent(ledgerDir, {
    ...common,
    type: 'AI_DECISION_RECORDED',
    payload: {
      decisionTrace: input.decisionTrace,
      compliancePosture: input.complianceReport?.summary,
      policyLifecycle: input.manifest.lifecycle,
      policyPrecedence: input.manifest.precedenceModel
    }
  });

  const relatedEvents: AccountabilityEvent[] = [];
  relatedEvents.push(appendLedgerEvent(ledgerDir, {
    ...common,
    type: 'POLICY_EVALUATED',
    payload: {
      decisionId: input.decisionTrace.decisionId,
      finalEffect: input.decisionTrace.finalEffect,
      decisionMode: input.decisionTrace.decisionMode,
      winningRules: input.decisionTrace.winningRules,
      approvalSummary: input.decisionTrace.approvalSummary,
      lifecycleSummary: input.decisionTrace.lifecycleSummary,
      precedenceSummary: input.decisionTrace.precedenceSummary
    }
  }));

  if (riskClass === 'high' || riskClass === 'critical') {
    relatedEvents.push(appendLedgerEvent(ledgerDir, {
      ...common,
      type: 'HIGH_RISK_USE_TRIGGERED',
      payload: {
        decisionId: input.decisionTrace.decisionId,
        riskClass,
        reason: 'Runtime decision context met high-risk or critical accountability threshold.',
        matchedDeny: input.decisionTrace.matchedDeny,
        matchedAllow: input.decisionTrace.matchedAllow
      }
    }));
  }

  const failedControls = extractFailedControls(input.decisionTrace);
  if (failedControls.length > 0) {
    relatedEvents.push(appendLedgerEvent(ledgerDir, {
      ...common,
      type: 'CONTROL_FAILURE_DETECTED',
      payload: {
        decisionId: input.decisionTrace.decisionId,
        failedControls
      }
    }));
  }

  if (input.decisionTrace.approvalsUsed.length > 0 || input.humanResponsible) {
    relatedEvents.push(appendLedgerEvent(ledgerDir, {
      ...common,
      type: 'ACCOUNTABILITY_ASSIGNED',
      payload: {
        decisionId: input.decisionTrace.decisionId,
        humanResponsible: input.humanResponsible,
        systemOwner: input.systemOwner,
        approvalsUsed: input.decisionTrace.approvalsUsed,
        approvalSummary: input.decisionTrace.approvalSummary
      }
    }));
  }

  if (input.redactionPaths && input.redactionPaths.length > 0) {
    relatedEvents.push(appendLedgerEvent(ledgerDir, {
      ...common,
      type: 'REDACTION_APPLIED',
      payload: {
        decisionId: input.decisionTrace.decisionId,
        redactedPaths: input.redactionPaths,
        reason: 'PII and sensitive decision inputs were excluded from the stored accountability payload.'
      }
    }));
  }

  return { primaryEvent, relatedEvents };
}

export function verifyLedger(ledgerDir: string): LedgerVerificationReport {
  const root = resolve(ledgerDir);
  const events = readLedgerEvents(root);
  const index = readLedgerIndex(root);
  const violations: LedgerVerificationViolation[] = [];
  let latestEventHash: string | undefined;
  const systemHeads: AccountabilityLedgerIndex['systemHeads'] = {};
  const decisionHeads: AccountabilityLedgerIndex['decisionHeads'] = {};
  const incidentHeads: AccountabilityLedgerIndex['incidentHeads'] = {};

  events.forEach((event, position) => {
    const expectedSequence = position + 1;
    if (event.sequence !== expectedSequence) {
      violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'SEQUENCE_GAP', message: `Expected sequence ${expectedSequence}, received ${event.sequence}.` });
    }

    if (event.previousEventHash !== latestEventHash) {
      violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'GLOBAL_CHAIN_BREAK', message: `Previous global hash mismatch at sequence ${event.sequence}.` });
    }

    const systemHead = systemHeads[event.systemId];
    if (event.previousSystemHash !== systemHead?.latestHash) {
      violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'SYSTEM_CHAIN_BREAK', message: `Previous system hash mismatch for '${event.systemId}'.` });
    }

    if (event.decisionId) {
      const decisionHead = decisionHeads[event.decisionId];
      if (event.previousDecisionHash !== decisionHead?.latestHash) {
        violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'DECISION_CHAIN_BREAK', message: `Previous decision hash mismatch for '${event.decisionId}'.` });
      }
    }

    if (event.incidentId) {
      const incidentHead = incidentHeads[event.incidentId];
      if (event.previousIncidentHash !== incidentHead?.latestHash) {
        violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'INCIDENT_CHAIN_BREAK', message: `Previous incident hash mismatch for '${event.incidentId}'.` });
      }
    }

    const expectedRedactedPayloadHash = event.redaction.mode === 'redacted' ? sha256(canonicalJson(event.payload)) : undefined;
    if (event.redactedPayloadHash !== expectedRedactedPayloadHash) {
      violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'REDACTED_PAYLOAD_HASH_MISMATCH', message: 'Stored redacted payload hash does not match the stored payload.' });
    }

    const withoutHash: Omit<AccountabilityEvent, 'eventHash'> = { ...event };
    delete (withoutHash as Partial<AccountabilityEvent>).eventHash;
    const expectedEventHash = sha256(canonicalJson(withoutHash));
    if (event.eventHash !== expectedEventHash) {
      violations.push({ sequence: event.sequence, eventId: event.eventId, code: 'EVENT_HASH_MISMATCH', message: 'Event hash does not match canonical event body.' });
    }

    latestEventHash = event.eventHash;
    systemHeads[event.systemId] = { latestHash: event.eventHash, sequence: event.sequence, eventCount: (systemHead?.eventCount ?? 0) + 1 };
    if (event.decisionId) {
      const decisionHead = decisionHeads[event.decisionId];
      decisionHeads[event.decisionId] = { latestHash: event.eventHash, sequence: event.sequence, eventCount: (decisionHead?.eventCount ?? 0) + 1, systemId: event.systemId };
    }
    if (event.incidentId) {
      const incidentHead = incidentHeads[event.incidentId];
      incidentHeads[event.incidentId] = {
        latestHash: event.eventHash,
        sequence: event.sequence,
        eventCount: (incidentHead?.eventCount ?? 0) + 1,
        decisionId: event.decisionId ?? incidentHead?.decisionId,
        status: event.type === 'INCIDENT_CLOSED' || event.type === 'REMEDIATION_ACCEPTED' ? 'closed' : (incidentHead?.status ?? 'open')
      };
    }
  });

  if (index.latestSequence !== events.length) {
    violations.push({ code: 'INDEX_SEQUENCE_MISMATCH', message: `Index latestSequence is ${index.latestSequence}; event store has ${events.length} event(s).` });
  }
  if (index.latestEventHash !== latestEventHash) {
    violations.push({ code: 'INDEX_HEAD_MISMATCH', message: 'Index latestEventHash does not match reconstructed global head.' });
  }
  compareHeadMaps('system', index.systemHeads, systemHeads, violations);
  compareHeadMaps('decision', index.decisionHeads, decisionHeads, violations);
  compareHeadMaps('incident', index.incidentHeads, incidentHeads, violations);

  return {
    schemaVersion: 'aipc.ledger-verification.v0.1',
    generatedAt: new Date().toISOString(),
    status: violations.length === 0 ? 'clean' : 'tampered',
    ledgerDir: root,
    eventCount: events.length,
    verifiedEventCount: events.length - violations.filter((item) => item.eventId).length,
    latestSequence: events.length,
    latestEventHash,
    systemHeads,
    decisionHeads,
    incidentHeads,
    violations
  };
}

export function buildProofBundle(ledgerDir: string, selector: ProofBundleSelector): AccountabilityProofBundle {
  const events = selectEvents(readLedgerEvents(ledgerDir), selector);
  const verification = verifyLedger(ledgerDir);
  const evidenceHashes = [...new Set(events.flatMap((event) => [event.evidenceHash, ...event.evidence.map((item) => item.hash).filter((hash): hash is string => Boolean(hash))]))].sort();
  const notes = [
    'This bundle proves event-order integrity through a hash chain and reconstructs the selected accountability scope.',
    'Redacted events intentionally store a redacted payload plus hashes of the original and redacted payloads for selective disclosure workflows.',
    'The bundle is a technical evidence packet, not a legal conclusion.'
  ];

  return {
    schemaVersion: 'aipc.accountability-proof-bundle.v0.1',
    generatedAt: new Date().toISOString(),
    selector,
    verification,
    events,
    chainSummary: {
      eventCount: events.length,
      firstSequence: events[0]?.sequence,
      lastSequence: events.at(-1)?.sequence,
      firstEventHash: events[0]?.eventHash,
      lastEventHash: events.at(-1)?.eventHash,
      systems: [...new Set(events.map((event) => event.systemId))].sort(),
      decisions: [...new Set(events.map((event) => event.decisionId).filter((value): value is string => Boolean(value)))].sort(),
      incidents: [...new Set(events.map((event) => event.incidentId).filter((value): value is string => Boolean(value)))].sort()
    },
    evidenceSummary: {
      evidenceCount: events.reduce((total, event) => total + event.evidence.length, 0),
      evidenceHashes,
      redactedEventCount: events.filter((event) => event.redaction.mode === 'redacted').length
    },
    reviewNotes: notes
  };
}

export function writeProofBundle(ledgerDir: string, selector: ProofBundleSelector, outDir: string): AccountabilityProofBundle {
  const bundle = buildProofBundle(ledgerDir, selector);
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, 'proof-bundle.json'), `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'ledger-verification.json'), `${JSON.stringify(bundle.verification, null, 2)}\n`, 'utf8');
  appendLedgerEvent(ledgerDir, {
    type: 'PROOF_BUNDLE_EXPORTED',
    actor: 'aipc-cli',
    systemId: bundle.chainSummary.systems[0] ?? 'unknown-system',
    decisionId: selector.decisionId,
    incidentId: selector.incidentId,
    riskClass: 'unknown',
    payload: {
      selector,
      outDir: root,
      exportedEventCount: bundle.events.length,
      proofBundleHash: sha256(canonicalJson(bundle))
    }
  });
  return bundle;
}

export function openIncident(ledgerDir: string, input: IncidentOpenInput): AccountabilityEvent {
  const incidentId = input.incidentId ?? buildIncidentId(input.decisionId, input.reason);
  return appendLedgerEvent(ledgerDir, {
    type: 'INCIDENT_OPENED',
    actor: input.actor,
    humanResponsible: input.humanResponsible,
    systemOwner: input.systemOwner,
    systemDepartment: input.systemDepartment,
    systemId: input.systemId,
    modelId: input.modelId,
    modelVersion: input.modelVersion,
    policyName: input.policyName,
    policyVersion: input.policyVersion,
    riskClass: input.severity ?? input.riskClass ?? 'high',
    decisionId: input.decisionId,
    incidentId,
    evidence: input.evidence,
    payload: {
      reason: input.reason,
      severity: input.severity ?? input.riskClass ?? 'high',
      status: 'open'
    }
  });
}

export function closeIncident(ledgerDir: string, input: IncidentCloseInput): { closed: AccountabilityEvent; remediation?: AccountabilityEvent } {
  const closed = appendLedgerEvent(ledgerDir, {
    type: 'INCIDENT_CLOSED',
    actor: input.actor,
    humanResponsible: input.humanResponsible,
    systemOwner: input.systemOwner,
    systemDepartment: input.systemDepartment,
    systemId: input.systemId,
    riskClass: input.riskClass ?? 'high',
    decisionId: input.decisionId,
    incidentId: input.incidentId,
    payload: {
      reason: input.reason,
      status: 'closed'
    }
  });
  const remediation = input.remediation ? appendLedgerEvent(ledgerDir, {
    type: 'REMEDIATION_ACCEPTED',
    actor: input.acceptedBy ?? input.actor,
    humanResponsible: input.humanResponsible,
    systemOwner: input.systemOwner,
    systemDepartment: input.systemDepartment,
    systemId: input.systemId,
    riskClass: input.riskClass ?? 'medium',
    decisionId: input.decisionId,
    incidentId: input.incidentId,
    payload: {
      remediation: input.remediation,
      acceptedBy: input.acceptedBy ?? input.actor
    }
  }) : undefined;
  return { closed, remediation };
}

export function reconstructIncident(ledgerDir: string, incidentId: string): IncidentReconstructionReport {
  const events = readLedgerEvents(ledgerDir);
  const incidentEvents = events.filter((event) => event.incidentId === incidentId);
  const decisionId = incidentEvents.find((event) => event.decisionId)?.decisionId;
  const relatedEvents = events.filter((event) => event.incidentId === incidentId || (decisionId && event.decisionId === decisionId));
  const decisionEvent = relatedEvents.find((event) => event.type === 'AI_DECISION_RECORDED');
  const trace = decisionEvent?.payload?.decisionTrace as Partial<DecisionTrace> | undefined;
  const latestIncident = incidentEvents.at(-1);
  const status = latestIncident?.type === 'INCIDENT_CLOSED' || latestIncident?.type === 'REMEDIATION_ACCEPTED' ? 'closed' : latestIncident ? 'open' : 'unknown';
  const proofBundle = buildProofBundle(ledgerDir, { incidentId });

  const report: IncidentReconstructionReport = {
    schemaVersion: 'aipc.incident-reconstruction.v0.1',
    generatedAt: new Date().toISOString(),
    incidentId,
    decisionId,
    status,
    policyState: {
      policyName: decisionEvent?.policyName ?? latestIncident?.policyName,
      policyVersion: decisionEvent?.policyVersion ?? latestIncident?.policyVersion,
      promptPolicyPackVersion: decisionEvent?.promptPolicyPackVersion ?? latestIncident?.promptPolicyPackVersion
    },
    modelState: {
      systemId: decisionEvent?.systemId ?? latestIncident?.systemId,
      modelId: decisionEvent?.modelId ?? latestIncident?.modelId,
      modelVersion: decisionEvent?.modelVersion ?? latestIncident?.modelVersion
    },
    decisionState: {
      finalEffect: trace?.finalEffect,
      decisionMode: trace?.decisionMode,
      explanation: trace?.explanation,
      approvalsUsed: trace?.approvalsUsed ?? [],
      lifecycleAllowed: trace?.lifecycleSummary?.allowed,
      inputSnapshot: trace?.input
    },
    accountabilityMap: buildAccountabilityMap(relatedEvents),
    controlFailureMatrix: buildControlFailureMatrix(relatedEvents),
    timeline: relatedEvents.map((event) => ({
      sequence: event.sequence,
      occurredAt: event.occurredAt,
      type: event.type,
      actor: event.actor,
      eventHash: event.eventHash,
      summary: summarizeEvent(event)
    })),
    evidencePacket: proofBundle,
    legalReviewPacket: {
      purpose: 'Support buyer, auditor, regulator, or counsel review by reconstructing the runtime decision state and evidence chain.',
      nonLegalDisclaimer: 'AIPC generates technical evidence and governance reconstruction artifacts. It does not provide legal advice or a legal conclusion.',
      questionsAnswered: [
        'What model and policy versions were active when the decision was made?',
        'What runtime input snapshot was evaluated, subject to configured redaction?',
        'Which controls failed or required human accountability?',
        'Who acted, who was responsible, and which system owned the decision?',
        'Can the event chain be verified as untampered?'
      ],
      unresolvedQuestions: proofBundle.verification.status === 'clean' ? [] : ['Ledger verification reported integrity violations that require independent review.']
    }
  };

  appendLedgerEvent(ledgerDir, {
    type: 'DECISION_RECONSTRUCTED',
    actor: 'aipc-cli',
    systemId: report.modelState?.systemId ?? 'unknown-system',
    decisionId,
    incidentId,
    policyName: report.policyState?.policyName,
    policyVersion: report.policyState?.policyVersion,
    modelId: report.modelState?.modelId,
    modelVersion: report.modelState?.modelVersion,
    riskClass: latestIncident?.riskClass ?? 'unknown',
    payload: {
      incidentId,
      decisionId,
      reconstructionHash: sha256(canonicalJson(report)),
      status
    }
  });

  return report;
}

export function writeIncidentReconstruction(ledgerDir: string, incidentId: string, outDir: string): IncidentReconstructionReport {
  const report = reconstructIncident(ledgerDir, incidentId);
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, 'incident-reconstruction.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'incident-timeline.json'), `${JSON.stringify(report.timeline, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'accountability-map.json'), `${JSON.stringify(report.accountabilityMap, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'control-failure-matrix.json'), `${JSON.stringify(report.controlFailureMatrix, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'evidence-packet.json'), `${JSON.stringify(report.evidencePacket, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'buyer-legal-review-packet.md'), renderIncidentReviewMarkdown(report), 'utf8');
  return report;
}

export function readLedgerEvents(ledgerDir: string): AccountabilityEvent[] {
  const eventsDir = join(resolve(ledgerDir), 'events');
  if (!existsSync(eventsDir)) {
    return [];
  }
  return readdirSync(eventsDir)
    .filter((fileName: string) => fileName.endsWith('.json'))
    .map((fileName: string) => JSON.parse(readFileSync(join(eventsDir, fileName), 'utf8')) as AccountabilityEvent)
    .sort((left: AccountabilityEvent, right: AccountabilityEvent) => left.sequence - right.sequence);
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

export function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

export function inferRiskClass(trace: DecisionTrace): AccountabilityRiskClass {
  const explicit = String(trace.input.context?.risk_level ?? '').toLowerCase();
  if (explicit === 'low' || explicit === 'medium' || explicit === 'high' || explicit === 'critical') {
    return explicit;
  }
  if (trace.finalEffect === 'deny' || trace.approvalSummary.status === 'missing') {
    return 'high';
  }
  return 'medium';
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalize(item));
  }
  if (value && typeof value === 'object') {
    const object = value as Record<string, unknown>;
    return Object.keys(object)
      .sort()
      .reduce<Record<string, unknown>>((acc, key) => {
        if (object[key] !== undefined) {
          acc[key] = canonicalize(object[key]);
        }
        return acc;
      }, {});
  }
  return value;
}

function redactObject(value: unknown, paths: string[]): unknown {
  const clone = cloneJson(value);
  for (const path of paths) {
    applyRedactionPath(clone, path.split('.').filter(Boolean));
  }
  return clone;
}

function applyRedactionPath(root: unknown, segments: string[]): void {
  if (!root || typeof root !== 'object' || segments.length === 0) return;
  const [head, ...tail] = segments;
  if (Array.isArray(root)) {
    for (const item of root) {
      applyRedactionPath(item, segments);
    }
    return;
  }
  const object = root as Record<string, unknown>;
  if (!(head in object)) return;
  if (tail.length === 0) {
    object[head] = '[REDACTED]';
    return;
  }
  applyRedactionPath(object[head], tail);
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function cleanOptional(value: string | undefined): string | undefined {
  const cleaned = value?.trim();
  return cleaned || undefined;
}

function buildEventId(type: AccountabilityEventType, systemId: string, decisionId: string | undefined, incidentId: string | undefined, sequence: number, occurredAt: string): string {
  const hash = sha256(`${type}|${systemId}|${decisionId ?? ''}|${incidentId ?? ''}|${sequence}|${occurredAt}`).slice(0, 16);
  return `${type.toLowerCase()}-${sequence}-${hash}`;
}

function buildIncidentId(decisionId: string, reason: string): string {
  return `inc-${sha256(`${decisionId}|${reason}|${new Date().toISOString()}`).slice(0, 16)}`;
}

function eventFileName(event: AccountabilityEvent): string {
  const padded = String(event.sequence).padStart(8, '0');
  return `${padded}-${event.eventId}.json`;
}

function normalizeEvidence(evidence: EvidenceDescriptor[]): EvidenceDescriptor[] {
  const seen = new Set<string>();
  const normalized: EvidenceDescriptor[] = [];
  for (const item of evidence) {
    const evidenceId = item.evidenceId || sha256(canonicalJson(item)).slice(0, 16);
    if (seen.has(evidenceId)) continue;
    seen.add(evidenceId);
    normalized.push({ ...item, evidenceId });
  }
  return normalized.sort((left, right) => left.evidenceId.localeCompare(right.evidenceId));
}

function extractFailedControls(trace: DecisionTrace): Array<{ ruleId: string; ruleName: string; requirementKind: string; expected?: string; actual?: string; details?: string }> {
  return trace.traces.flatMap((ruleTrace) => ruleTrace.requirementChecks
    .filter((check) => !check.passed)
    .map((check) => ({
      ruleId: ruleTrace.ruleId,
      ruleName: ruleTrace.ruleName,
      requirementKind: check.kind,
      expected: check.expected,
      actual: check.actual,
      details: check.details
    })));
}

function compareHeadMaps(label: string, expected: Record<string, unknown>, actual: Record<string, unknown>, violations: LedgerVerificationViolation[]): void {
  const expectedJson = canonicalJson(expected);
  const actualJson = canonicalJson(actual);
  if (expectedJson !== actualJson) {
    violations.push({ code: `${label.toUpperCase()}_HEAD_MISMATCH`, message: `Index ${label} heads do not match reconstructed ${label} heads.` });
  }
}

function selectEvents(events: AccountabilityEvent[], selector: ProofBundleSelector): AccountabilityEvent[] {
  const selected = events.filter((event) => {
    if (selector.eventId && event.eventId !== selector.eventId) return false;
    if (selector.decisionId && event.decisionId !== selector.decisionId) return false;
    if (selector.incidentId && event.incidentId !== selector.incidentId) return false;
    if (selector.systemId && event.systemId !== selector.systemId) return false;
    return true;
  });
  return selected.sort((left: AccountabilityEvent, right: AccountabilityEvent) => left.sequence - right.sequence);
}

function buildAccountabilityMap(events: AccountabilityEvent[]): IncidentReconstructionReport['accountabilityMap'] {
  const map = new Map<string, { actor: string; role: 'event_actor' | 'human_responsible' | 'system_owner' | 'accepted_by'; eventIds: string[] }>();
  const push = (actor: string | undefined, role: 'event_actor' | 'human_responsible' | 'system_owner' | 'accepted_by', eventId: string) => {
    if (!actor) return;
    const key = `${role}:${actor}`;
    const current = map.get(key) ?? { actor, role, eventIds: [] };
    current.eventIds.push(eventId);
    map.set(key, current);
  };
  for (const event of events) {
    push(event.actor, 'event_actor', event.eventId);
    push(event.humanResponsible, 'human_responsible', event.eventId);
    push(event.systemOwner, 'system_owner', event.eventId);
    const acceptedBy = event.payload.acceptedBy;
    if (typeof acceptedBy === 'string') push(acceptedBy, 'accepted_by', event.eventId);
  }
  return [...map.values()].sort((left, right) => `${left.role}:${left.actor}`.localeCompare(`${right.role}:${right.actor}`));
}

function buildControlFailureMatrix(events: AccountabilityEvent[]): IncidentReconstructionReport['controlFailureMatrix'] {
  const failures: IncidentReconstructionReport['controlFailureMatrix'] = [];
  for (const event of events) {
    if (event.type === 'CONTROL_FAILURE_DETECTED' && Array.isArray(event.payload.failedControls)) {
      for (const control of event.payload.failedControls as Array<Record<string, unknown>>) {
        failures.push({
          control: String(control.ruleName ?? control.requirementKind ?? 'unknown_control'),
          expected: control.expected ? String(control.expected) : undefined,
          actual: control.actual ? String(control.actual) : undefined,
          failedAtEventId: event.eventId,
          severity: event.riskClass,
          details: control.details ? String(control.details) : undefined
        });
      }
    }
  }
  return failures;
}

function summarizeEvent(event: AccountabilityEvent): string {
  if (event.type === 'AI_DECISION_RECORDED') {
    return `Decision ${event.decisionId ?? 'unknown'} recorded with risk class ${event.riskClass}.`;
  }
  if (event.type === 'POLICY_EVALUATED') {
    return `Policy ${event.policyName ?? 'unknown'}@${event.policyVersion ?? 'unknown'} evaluated.`;
  }
  if (event.type === 'INCIDENT_OPENED') {
    return `Incident opened: ${String(event.payload.reason ?? 'no reason provided')}.`;
  }
  if (event.type === 'INCIDENT_CLOSED') {
    return `Incident closed: ${String(event.payload.reason ?? 'no reason provided')}.`;
  }
  if (event.type === 'CONTROL_FAILURE_DETECTED') {
    return 'Control failure detected and bound to accountability chain.';
  }
  return `${event.type} event captured.`;
}

function renderIncidentReviewMarkdown(report: IncidentReconstructionReport): string {
  const lines = [
    '# AIPC Incident Reconstruction Packet',
    '',
    `Generated at: ${report.generatedAt}`,
    `Incident ID: ${report.incidentId}`,
    `Decision ID: ${report.decisionId ?? 'unknown'}`,
    `Status: ${report.status}`,
    '',
    '## Policy and Model State',
    '',
    `- Policy: ${report.policyState?.policyName ?? 'unknown'}@${report.policyState?.policyVersion ?? 'unknown'}`,
    `- Prompt / policy pack: ${report.policyState?.promptPolicyPackVersion ?? 'unspecified'}`,
    `- System: ${report.modelState?.systemId ?? 'unknown'}`,
    `- Model: ${report.modelState?.modelId ?? 'unknown'}@${report.modelState?.modelVersion ?? 'unknown'}`,
    '',
    '## Decision State',
    '',
    `- Final effect: ${report.decisionState?.finalEffect ?? 'unknown'}`,
    `- Decision mode: ${report.decisionState?.decisionMode ?? 'unknown'}`,
    `- Lifecycle allowed: ${String(report.decisionState?.lifecycleAllowed ?? 'unknown')}`,
    `- Approvals used: ${(report.decisionState?.approvalsUsed ?? []).join(', ') || 'none'}`,
    `- Explanation: ${report.decisionState?.explanation ?? 'unavailable'}`,
    '',
    '## Control Failure Matrix',
    '',
    report.controlFailureMatrix.length === 0 ? '- No failed controls were reconstructed from the selected incident scope.' : report.controlFailureMatrix.map((item) => `- ${item.control}: expected ${item.expected ?? 'n/a'}, actual ${item.actual ?? 'n/a'} (${item.severity})`).join('\n'),
    '',
    '## Accountability Map',
    '',
    report.accountabilityMap.length === 0 ? '- No actors reconstructed.' : report.accountabilityMap.map((item) => `- ${item.actor} — ${item.role} — ${item.eventIds.length} event(s)`).join('\n'),
    '',
    '## Evidence Integrity',
    '',
    `- Ledger verification: ${report.evidencePacket.verification.status}`,
    `- Proof events: ${report.evidencePacket.chainSummary.eventCount}`,
    `- Last event hash: ${report.evidencePacket.chainSummary.lastEventHash ?? 'none'}`,
    '',
    '## Review Boundary',
    '',
    report.legalReviewPacket.nonLegalDisclaimer,
    ''
  ];
  return `${lines.join('\n')}\n`;
}
