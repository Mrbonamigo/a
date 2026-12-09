import { createHmac, timingSafeEqual } from 'crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import {
  AccountabilityEvent,
  LedgerVerificationReport,
  canonicalJson,
  readLedgerEvents,
  sha256,
  verifyLedger
} from '../../accountability-ledger/src';

export const AIPC_LEDGER_SIGNING_KEY_REQUIRED = 'AIPC_LEDGER_SIGNING_KEY_REQUIRED';

export type LedgerPrivacyProfile = 'full' | 'redacted' | 'counsel' | 'buyer' | 'regulator';
export type LedgerStorageAdapterKind = 'local_fs' | 'sqlite' | 'postgres' | 'object_storage';

export interface LedgerV2Signature {
  schemaVersion: 'aipc.ledger-signature.v1';
  eventId: string;
  eventHash: string;
  keyId: string;
  algorithm: 'hmac-sha256-v1';
  signature: string;
  signedAt: string;
  caveat: string;
}

export interface LedgerV2SignedEvent {
  schemaVersion: 'aipc.signed-ledger-event.v1';
  event: AccountabilityEvent;
  signature: LedgerV2Signature;
}

export interface LedgerV2MerkleCheckpoint {
  schemaVersion: 'aipc.ledger-merkle-checkpoint.v1';
  checkpointId: string;
  generatedAt: string;
  scope: string;
  eventCount: number;
  firstSequence?: number;
  lastSequence?: number;
  merkleRoot?: string;
  leafHashes: string[];
  signer: LedgerV2Signature;
  retention: LedgerRetentionPolicy;
  legalHold: LegalHoldPolicy;
  storageAdapters: LedgerStorageAdapterDescriptor[];
  verification: LedgerVerificationReport;
}

export interface LedgerStorageAdapterDescriptor {
  kind: LedgerStorageAdapterKind;
  label: string;
  status: 'implemented-local' | 'contract-ready' | 'future-kms-ready';
  durabilityRole: string;
  notes: string[];
}

export interface LedgerRetentionPolicy {
  schemaVersion: 'aipc.ledger-retention-policy.v1';
  defaultRetentionDays: number;
  destructionCertificateRequired: boolean;
  destructionCertificateTemplate: {
    fields: string[];
    evidenceHashRequired: boolean;
  };
  notes: string[];
}

export interface LegalHoldPolicy {
  schemaVersion: 'aipc.ledger-legal-hold.v1';
  enabled: boolean;
  reason?: string;
  releaseRequires: string[];
  deleteBehavior: 'blocked' | 'certificate_required';
}

export interface LedgerPrivacyView {
  schemaVersion: 'aipc.ledger-privacy-view.v1';
  profile: LedgerPrivacyProfile;
  generatedAt: string;
  eventCount: number;
  visibleFields: string[];
  events: Array<Record<string, unknown>>;
  limitationNotes: string[];
}

export interface LedgerV2VerificationReport {
  schemaVersion: 'aipc.ledger-v2-verification.v1';
  generatedAt: string;
  baseVerification: LedgerVerificationReport;
  checkpoint?: {
    checkpointId: string;
    expectedMerkleRoot?: string;
    actualMerkleRoot?: string;
    matches: boolean;
  };
  signatureSummary: {
    signedEventCount: number;
    unsignedEventCount: number;
    algorithm: string;
  };
  status: 'clean' | 'tampered' | 'checkpoint_mismatch';
  notes: string[];
}

export interface LedgerV2Export {
  checkpoint: LedgerV2MerkleCheckpoint;
  signedEvents: LedgerV2SignedEvent[];
  privacyViews: LedgerPrivacyView[];
  verification: LedgerV2VerificationReport;
}

export function assertLedgerSigningKey(signingKey: string | undefined): string {
  if (!signingKey || signingKey.trim().length < 32 || /change-me|placeholder|dev-secret|local-dev-only/i.test(signingKey)) {
    const err = new Error(`${AIPC_LEDGER_SIGNING_KEY_REQUIRED}: Ledger v2 requires an HMAC-SHA256 signing key of at least 32 non-placeholder characters.`);
    (err as Error & { code: string }).code = AIPC_LEDGER_SIGNING_KEY_REQUIRED;
    throw err;
  }
  return signingKey;
}

export function buildSignedEvent(
  event: AccountabilityEvent,
  options: { signingKey?: string; keyId?: string } | string = {},
  maybeKeyId?: string
): LedgerV2SignedEvent {
  const keyId = typeof options === 'string' ? (maybeKeyId ?? 'aipc-ledger-hmac-k1') : (options.keyId ?? 'aipc-ledger-hmac-k1');
  const rawKey = typeof options === 'string' ? options : (options.signingKey ?? process.env.AIPC_LEDGER_SIGNING_KEY);
  const signingKey = assertLedgerSigningKey(rawKey);
  const signedAt = new Date().toISOString();
  const signature: LedgerV2Signature = {
    schemaVersion: 'aipc.ledger-signature.v1',
    eventId: event.eventId,
    eventHash: event.eventHash,
    keyId,
    algorithm: 'hmac-sha256-v1',
    signature: computeEventHmac(event.eventId, event.eventHash, keyId, signingKey),
    signedAt,
    caveat: 'Signed with symmetric HMAC-SHA256 key; upgrade to hardware KMS/asymmetric custody for third-party notarization.'
  };
  return {
    schemaVersion: 'aipc.signed-ledger-event.v1',
    event,
    signature
  };
}

export function verifySignedEvent(signedEvent: LedgerV2SignedEvent, signingKey: string): boolean {
  const key = assertLedgerSigningKey(signingKey);
  if (
    signedEvent.signature.algorithm !== 'hmac-sha256-v1' ||
    signedEvent.signature.eventId !== signedEvent.event.eventId ||
    signedEvent.signature.eventHash !== signedEvent.event.eventHash
  ) {
    return false;
  }
  const expected = computeEventHmac(
    signedEvent.event.eventId,
    signedEvent.event.eventHash,
    signedEvent.signature.keyId,
    key
  );
  return safeHexEqual(signedEvent.signature.signature, expected);
}

export function verifyMerkleCheckpointSignature(checkpoint: LedgerV2MerkleCheckpoint, signingKey: string): boolean {
  const key = assertLedgerSigningKey(signingKey);
  const merkleValue = checkpoint.merkleRoot ?? 'empty-ledger';
  if (
    checkpoint.signer.algorithm !== 'hmac-sha256-v1' ||
    checkpoint.signer.eventId !== checkpoint.checkpointId ||
    checkpoint.signer.eventHash !== merkleValue
  ) {
    return false;
  }
  const expected = computeCheckpointHmac(
    checkpoint.checkpointId,
    merkleValue,
    checkpoint.signer.keyId,
    key
  );
  return safeHexEqual(checkpoint.signer.signature, expected);
}

export function buildMerkleCheckpoint(input: {
  ledgerDir: string;
  scope?: string;
  keyId?: string;
  signingKey?: string;
  retentionDays?: number;
  legalHold?: boolean;
  legalHoldReason?: string;
}): LedgerV2MerkleCheckpoint {
  const signingKey = assertLedgerSigningKey(input.signingKey ?? process.env.AIPC_LEDGER_SIGNING_KEY);
  const keyId = input.keyId ?? 'aipc-ledger-hmac-k1';
  const events = readLedgerEvents(input.ledgerDir);
  const verification = verifyLedger(input.ledgerDir);
  const leafHashes = events.map((event) => event.eventHash);
  const merkleRoot = computeMerkleRoot(leafHashes);
  const checkpointBody = {
    scope: input.scope ?? 'global',
    eventCount: events.length,
    firstSequence: events[0]?.sequence,
    lastSequence: events.at(-1)?.sequence,
    merkleRoot,
    leafHashes
  };
  const checkpointId = `chk-${sha256(canonicalJson(checkpointBody)).slice(0, 20)}`;
  const signer = signPayload(checkpointId, merkleRoot ?? 'empty-ledger', keyId, signingKey);
  return {
    schemaVersion: 'aipc.ledger-merkle-checkpoint.v1',
    checkpointId,
    generatedAt: new Date().toISOString(),
    scope: input.scope ?? 'global',
    eventCount: events.length,
    firstSequence: events[0]?.sequence,
    lastSequence: events.at(-1)?.sequence,
    merkleRoot,
    leafHashes,
    signer,
    retention: buildRetentionPolicy(input.retentionDays ?? 2555),
    legalHold: buildLegalHoldPolicy(Boolean(input.legalHold), input.legalHoldReason),
    storageAdapters: buildStorageAdapterCatalog(),
    verification
  };
}

export function buildLedgerV2Export(input: {
  ledgerDir: string;
  scope?: string;
  keyId?: string;
  signingKey?: string;
  retentionDays?: number;
  legalHold?: boolean;
  legalHoldReason?: string;
}): LedgerV2Export {
  const signingKey = assertLedgerSigningKey(input.signingKey ?? process.env.AIPC_LEDGER_SIGNING_KEY);
  const events = readLedgerEvents(input.ledgerDir);
  const checkpoint = buildMerkleCheckpoint({ ...input, signingKey });
  const signedEvents = events.map((event) => buildSignedEvent(event, { signingKey, keyId: input.keyId }));
  const privacyViews = buildPrivacyViews(events);
  const verification = buildLedgerV2Verification(input.ledgerDir, checkpoint, signedEvents, signingKey);
  return { checkpoint, signedEvents, privacyViews, verification };
}

export function writeLedgerV2Export(input: {
  ledgerDir: string;
  outDir: string;
  scope?: string;
  keyId?: string;
  signingKey?: string;
  retentionDays?: number;
  legalHold?: boolean;
  legalHoldReason?: string;
}): LedgerV2Export {
  const root = resolve(input.outDir);
  mkdirSync(root, { recursive: true });
  const exported = buildLedgerV2Export(input);
  writeFileSync(join(root, 'merkle-checkpoint.json'), `${JSON.stringify(exported.checkpoint, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'signed-events.json'), `${JSON.stringify(exported.signedEvents, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'privacy-views.json'), `${JSON.stringify(exported.privacyViews, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'storage-adapters.json'), `${JSON.stringify(exported.checkpoint.storageAdapters, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'retention-policy.json'), `${JSON.stringify(exported.checkpoint.retention, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'legal-hold-policy.json'), `${JSON.stringify(exported.checkpoint.legalHold, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'ledger-v2-verification.json'), `${JSON.stringify(exported.verification, null, 2)}\n`, 'utf8');
  writeFileSync(join(root, 'ledger-v2-review.md'), renderLedgerV2Markdown(exported), 'utf8');
  return exported;
}

export function readMerkleCheckpoint(path: string): LedgerV2MerkleCheckpoint {
  return JSON.parse(readFileSync(resolve(path), 'utf8')) as LedgerV2MerkleCheckpoint;
}

export function buildLedgerV2Verification(
  ledgerDir: string,
  checkpoint?: LedgerV2MerkleCheckpoint,
  signedEvents?: LedgerV2SignedEvent[],
  signingKeyArg?: string
): LedgerV2VerificationReport {
  const baseVerification = verifyLedger(ledgerDir);
  const events = readLedgerEvents(ledgerDir);
  const actualMerkleRoot = computeMerkleRoot(events.map((event) => event.eventHash));
  const checkpointMatches = checkpoint ? checkpoint.merkleRoot === actualMerkleRoot : true;
  const requiresSignatureVerification = Boolean(checkpoint || (signedEvents && signedEvents.length > 0));
  const key = requiresSignatureVerification
    ? assertLedgerSigningKey(signingKeyArg ?? process.env.AIPC_LEDGER_SIGNING_KEY)
    : undefined;
  const checkpointSignatureValid = checkpoint && key ? verifyMerkleCheckpointSignature(checkpoint, key) : true;
  const signedEventSignaturesValid = signedEvents && key
    ? signedEvents.every((item) => verifySignedEvent(item, key))
    : true;
  const signedEventCount = signedEvents?.length ?? 0;
  const unsignedEventCount = Math.max(0, events.length - signedEventCount);
  const status = baseVerification.status !== 'clean' || !checkpointSignatureValid || !signedEventSignaturesValid
    ? 'tampered'
    : checkpointMatches
      ? 'clean'
      : 'checkpoint_mismatch';
  return {
    schemaVersion: 'aipc.ledger-v2-verification.v1',
    generatedAt: new Date().toISOString(),
    baseVerification,
    checkpoint: checkpoint ? {
      checkpointId: checkpoint.checkpointId,
      expectedMerkleRoot: checkpoint.merkleRoot,
      actualMerkleRoot,
      matches: checkpointMatches
    } : undefined,
    signatureSummary: {
      signedEventCount,
      unsignedEventCount,
      algorithm: 'hmac-sha256-v1'
    },
    status,
    notes: [
      'Ledger v2 verification layers Merkle checkpoint validation and HMAC-SHA256 verification on top of the v1 hash-chain verifier.',
      'HMAC signatures authenticate events using AIPC_LEDGER_SIGNING_KEY; upgrade to KMS/HSM asymmetric custody for external notarization.',
      'Privacy views are selective-disclosure exports; the full ledger should remain access-controlled.'
    ]
  };
}

export function buildPrivacyViews(events: AccountabilityEvent[]): LedgerPrivacyView[] {
  return (['full', 'redacted', 'counsel', 'buyer', 'regulator'] as LedgerPrivacyProfile[]).map((profile) => buildPrivacyView(events, profile));
}

export function buildPrivacyView(events: AccountabilityEvent[], profile: LedgerPrivacyProfile): LedgerPrivacyView {
  const visibleFields = fieldsForProfile(profile);
  return {
    schemaVersion: 'aipc.ledger-privacy-view.v1',
    profile,
    generatedAt: new Date().toISOString(),
    eventCount: events.length,
    visibleFields,
    events: events.map((event) => projectEvent(event, profile)),
    limitationNotes: [
      'Redaction and projection preserve reviewability but may omit sensitive payload details.',
      'Hash fields remain available so reviewers can tie selective disclosure back to the source event chain.',
      'Counsel/regulator profiles may still require case-specific redaction review.'
    ]
  };
}

export function buildStorageAdapterCatalog(): LedgerStorageAdapterDescriptor[] {
  return [
    {
      kind: 'local_fs',
      label: 'Local filesystem append-only directory',
      status: 'implemented-local',
      durabilityRole: 'Default demo and offline diligence storage.',
      notes: ['Stores JSON events and NDJSON stream.', 'Suitable for buyer demo and reproducibility tests.']
    },
    {
      kind: 'sqlite',
      label: 'SQLite event store contract',
      status: 'contract-ready',
      durabilityRole: 'Single-node embedded persistence for transfer-ready deployments.',
      notes: ['Keeps footprint low.', 'Can support encryption-at-rest through SQLCipher in hardened builds.']
    },
    {
      kind: 'postgres',
      label: 'Postgres event store contract',
      status: 'contract-ready',
      durabilityRole: 'Enterprise multi-user operational persistence.',
      notes: ['Useful for API/UI command center deployments.', 'Can be paired with row-level security and backup policies.']
    },
    {
      kind: 'object_storage',
      label: 'WORM/object storage compatible archive path',
      status: 'future-kms-ready',
      durabilityRole: 'Long-retention proof archive and external verification handoff.',
      notes: ['Designed for S3-compatible storage.', 'Object lock/WORM semantics should be configured by the buyer environment.']
    }
  ];
}

export function buildRetentionPolicy(defaultRetentionDays: number): LedgerRetentionPolicy {
  return {
    schemaVersion: 'aipc.ledger-retention-policy.v1',
    defaultRetentionDays,
    destructionCertificateRequired: true,
    destructionCertificateTemplate: {
      fields: ['scope', 'requested_by', 'approved_by', 'reason', 'retention_policy', 'destroyed_at', 'evidence_hash', 'legal_hold_checked'],
      evidenceHashRequired: true
    },
    notes: [
      'Retention is metadata and policy scaffolding in this pack; destructive operations should be blocked when legal hold is enabled.',
      'Buyer deployments can map this policy into database TTL jobs, object lifecycle rules, or counsel-approved workflows.'
    ]
  };
}

export function buildLegalHoldPolicy(enabled: boolean, reason?: string): LegalHoldPolicy {
  return {
    schemaVersion: 'aipc.ledger-legal-hold.v1',
    enabled,
    reason,
    releaseRequires: ['named_counsel_or_security_owner', 'reason', 'timestamp', 'release_hash'],
    deleteBehavior: enabled ? 'blocked' : 'certificate_required'
  };
}

export function computeMerkleRoot(leafHashes: string[]): string | undefined {
  if (leafHashes.length === 0) return undefined;
  let level = [...leafHashes].sort();
  while (level.length > 1) {
    const next: string[] = [];
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index];
      const right = level[index + 1] ?? left;
      next.push(sha256(`${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

export function renderLedgerV2Markdown(exported: LedgerV2Export): string {
  const lines = [
    '# AIPC Ledger v2 Review Packet',
    '',
    `Checkpoint: ${exported.checkpoint.checkpointId}`,
    `Events: ${exported.checkpoint.eventCount}`,
    `Merkle root: ${exported.checkpoint.merkleRoot ?? 'empty-ledger'}`,
    `Verification: ${exported.verification.status}`,
    '',
    '## Signed events',
    '',
    `- Signed event count: ${exported.verification.signatureSummary.signedEventCount}`,
    `- Algorithm: ${exported.verification.signatureSummary.algorithm}`,
    '',
    '## Privacy views',
    '',
    ...exported.privacyViews.map((view) => `- ${view.profile}: ${view.visibleFields.join(', ')}`),
    '',
    '## Storage adapters',
    '',
    ...exported.checkpoint.storageAdapters.map((adapter) => `- ${adapter.label}: ${adapter.status}`),
    '',
    '## Boundary',
    '',
    '- This packet is technical governance evidence, not legal advice or notarization.',
    '- KMS/HSM-backed signing can replace local-dev signatures during enterprise hardening.'
  ];
  return `${lines.join('\n')}\n`;
}

function signPayload(eventId: string, eventHash: string, keyId: string, signingKey: string): LedgerV2Signature {
  return {
    schemaVersion: 'aipc.ledger-signature.v1',
    eventId,
    eventHash,
    keyId,
    algorithm: 'hmac-sha256-v1',
    signature: computeCheckpointHmac(eventId, eventHash, keyId, signingKey),
    signedAt: new Date().toISOString(),
    caveat: 'Signed with symmetric HMAC-SHA256 key; upgrade to hardware KMS/asymmetric custody for third-party notarization.'
  };
}

function computeEventHmac(eventId: string, eventHash: string, keyId: string, signingKey: string): string {
  return createHmac('sha256', signingKey)
    .update(canonicalJson({ domain: 'aipc.ledger-event.v2', eventId, eventHash, keyId }))
    .digest('hex');
}

function computeCheckpointHmac(checkpointId: string, merkleRoot: string, keyId: string, signingKey: string): string {
  return createHmac('sha256', signingKey)
    .update(canonicalJson({ domain: 'aipc.ledger-checkpoint.v2', checkpointId, merkleRoot, keyId }))
    .digest('hex');
}

function safeHexEqual(left: string, right: string): boolean {
  const a = Buffer.from(left.toLowerCase(), 'utf8');
  const b = Buffer.from(right.toLowerCase(), 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function fieldsForProfile(profile: LedgerPrivacyProfile): string[] {
  if (profile === 'full') return ['eventId', 'type', 'occurredAt', 'actor', 'systemId', 'decisionId', 'incidentId', 'payload', 'hashes', 'evidence'];
  if (profile === 'counsel') return ['eventId', 'type', 'occurredAt', 'actor', 'systemOwner', 'decisionId', 'incidentId', 'payloadSummary', 'hashes', 'evidence'];
  if (profile === 'regulator') return ['eventId', 'type', 'occurredAt', 'policyName', 'policyVersion', 'riskClass', 'decisionId', 'incidentId', 'payloadSummary', 'hashes', 'evidence'];
  if (profile === 'buyer') return ['eventId', 'type', 'occurredAt', 'policyName', 'policyVersion', 'riskClass', 'decisionId', 'hashes', 'evidenceSummary'];
  return ['eventId', 'type', 'occurredAt', 'riskClass', 'decisionId', 'incidentId', 'hashes'];
}

function projectEvent(event: AccountabilityEvent, profile: LedgerPrivacyProfile): Record<string, unknown> {
  const hashes = {
    eventHash: event.eventHash,
    payloadHash: event.payloadHash,
    redactedPayloadHash: event.redactedPayloadHash,
    evidenceHash: event.evidenceHash,
    previousEventHash: event.previousEventHash
  };
  const base = {
    eventId: event.eventId,
    type: event.type,
    occurredAt: event.occurredAt,
    policyName: event.policyName,
    policyVersion: event.policyVersion,
    riskClass: event.riskClass,
    decisionId: event.decisionId,
    incidentId: event.incidentId,
    hashes
  };
  if (profile === 'full') {
    return { ...base, actor: event.actor, systemId: event.systemId, payload: event.payload, evidence: event.evidence };
  }
  if (profile === 'counsel') {
    return { ...base, actor: event.actor, systemOwner: event.systemOwner, payloadSummary: summarizePayload(event.payload), evidence: event.evidence };
  }
  if (profile === 'regulator') {
    return { ...base, payloadSummary: summarizePayload(event.payload), evidence: event.evidence };
  }
  if (profile === 'buyer') {
    return { ...base, evidenceSummary: { evidenceCount: event.evidence.length, evidenceHash: event.evidenceHash } };
  }
  return base;
}

function summarizePayload(payload: Record<string, unknown>): Record<string, unknown> {
  return {
    keys: Object.keys(payload).sort(),
    decisionId: typeof payload.decisionId === 'string' ? payload.decisionId : undefined,
    finalEffect: typeof payload.finalEffect === 'string' ? payload.finalEffect : undefined,
    status: typeof payload.status === 'string' ? payload.status : undefined,
    reason: typeof payload.reason === 'string' ? payload.reason : undefined
  };
}
