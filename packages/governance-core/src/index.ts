import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'fs';
import { join, resolve } from 'path';
import { PromotionStage } from '../../aipl-ast/src';
import { readIndex, RegistryEntry } from '../../registry/src';

export type GovernanceEventType =
  | 'proposal_created'
  | 'promotion_approved'
  | 'promotion_completed'
  | 'rollback_completed'
  | 'waiver_granted'
  | 'waiver_revoked';

export interface GovernanceWaiver {
  waiverId: string;
  scope: string;
  grantedBy: string;
  reason: string;
  expiresAt?: string;
  status: 'active' | 'revoked' | 'expired';
}

export interface GovernanceEvent {
  schemaVersion: 'aipc.governance-event.v0.1';
  eventId: string;
  type: GovernanceEventType;
  occurredAt: string;
  policyName: string;
  version: string;
  actor: string;
  stage?: PromotionStage;
  reason?: string;
  metadata?: Record<string, unknown>;
}

export interface GovernanceReport {
  schemaVersion: 'aipc.governance-report.v0.1';
  policyName: string;
  latestVersion?: string;
  entries: Array<{
    version: string;
    stage?: PromotionStage;
    proposedBy?: string;
    approvedBy: string[];
    promotedBy?: string;
    approvedAt?: string;
    changeReason?: string;
    separationOfDuties: {
      status: 'clean' | 'violation';
      violations: string[];
    };
  }>;
  activeWaivers: GovernanceWaiver[];
  timeline: GovernanceEvent[];
  summary: {
    totalEntries: number;
    productionEntries: number;
    activeWaivers: number;
    hasSeparationOfDutiesViolations: boolean;
  };
}

export interface PromotionPatch {
  stage?: PromotionStage;
  proposedBy?: string;
  approvedBy?: string[];
  approvedAt?: string;
  promotedBy?: string;
  changeReason?: string;
  promotionTicket?: string;
  rollbackOf?: string;
}

export interface WaiverGrantInput {
  policyName: string;
  version: string;
  grantedBy: string;
  reason: string;
  scope: string;
  expiresAt?: string;
}

export function evaluateSeparationOfDuties(input: {
  proposedBy?: string;
  approvedBy?: string[];
  promotedBy?: string;
}): { status: 'clean' | 'violation'; violations: string[] } {
  const violations: string[] = [];
  const approvedBy = [...new Set((input.approvedBy ?? []).filter(Boolean))];
  if (input.proposedBy && approvedBy.includes(input.proposedBy)) {
    violations.push(`proposedBy '${input.proposedBy}' must not also approve the same promotion.`);
  }
  if (input.proposedBy && input.promotedBy && input.proposedBy === input.promotedBy) {
    violations.push(`proposedBy '${input.proposedBy}' must not also promote the same policy.`);
  }
  if (input.promotedBy && approvedBy.includes(input.promotedBy)) {
    violations.push(`promotedBy '${input.promotedBy}' must not also appear in approvedBy.`);
  }
  return {
    status: violations.length > 0 ? 'violation' : 'clean',
    violations
  };
}

export function readGovernanceEvents(registryDir: string, policyName?: string): GovernanceEvent[] {
  const root = resolve(registryDir);
  const logPath = join(root, 'governance-log.json');
  if (!existsSync(logPath)) {
    return [];
  }
  const events = JSON.parse(readFileSync(logPath, 'utf8')) as GovernanceEvent[];
  return policyName ? events.filter((event) => event.policyName === policyName) : events;
}

export function appendGovernanceEvent(registryDir: string, event: Omit<GovernanceEvent, 'schemaVersion' | 'eventId' | 'occurredAt'> & Partial<Pick<GovernanceEvent, 'occurredAt'>>): GovernanceEvent {
  const root = resolve(registryDir);
  mkdirSync(root, { recursive: true });
  const logPath = join(root, 'governance-log.json');
  const existing = readGovernanceEvents(root);
  const occurredAt = event.occurredAt ?? new Date().toISOString();
  const finalized: GovernanceEvent = {
    schemaVersion: 'aipc.governance-event.v0.1',
    eventId: buildEventId(event.policyName, event.version, event.type, occurredAt),
    occurredAt,
    ...event
  };
  existing.push(finalized);
  existing.sort((left, right) => left.occurredAt.localeCompare(right.occurredAt));
  writeFileSync(logPath, `${JSON.stringify(existing, null, 2)}\n`, 'utf8');
  return finalized;
}

export function updatePromotionMetadata(registryDir: string, selector: { policyName: string; version: string }, patch: PromotionPatch): RegistryEntry {
  const root = resolve(registryDir);
  const index = readIndex(root);
  const entry = index.entries.find((item) => item.policyName === selector.policyName && item.version === selector.version);
  if (!entry) {
    throw new Error(`No registry entry found for ${selector.policyName}@${selector.version}.`);
  }
  const mergedPromotion = {
    ...(entry.promotion ?? {}),
    ...normalizePromotionPatch(patch)
  };
  entry.promotion = mergedPromotion;
  if (patch.stage) {
    entry.manifestStage = patch.stage;
  }
  persistRegistryEntry(root, entry);
  const sod = evaluateSeparationOfDuties({
    proposedBy: mergedPromotion.proposedBy,
    approvedBy: mergedPromotion.approvedBy,
    promotedBy: mergedPromotion.promotedBy
  });
  appendGovernanceEvent(root, {
    type: patch.rollbackOf ? 'rollback_completed' : 'promotion_completed',
    policyName: entry.policyName,
    version: entry.version,
    actor: patch.promotedBy ?? patch.approvedBy?.[0] ?? 'system',
    stage: entry.manifestStage,
    reason: patch.changeReason,
    metadata: {
      promotion: entry.promotion,
      separationOfDuties: sod
    }
  });
  return entry;
}

export function grantWaiver(registryDir: string, input: WaiverGrantInput): GovernanceWaiver {
  const waiverId = buildWaiverId(input.policyName, input.version, input.scope, input.grantedBy, input.expiresAt);
  const waiver: GovernanceWaiver = {
    waiverId,
    scope: input.scope,
    grantedBy: input.grantedBy,
    reason: input.reason,
    expiresAt: input.expiresAt,
    status: computeWaiverStatus(input.expiresAt)
  };
  appendGovernanceEvent(registryDir, {
    type: 'waiver_granted',
    policyName: input.policyName,
    version: input.version,
    actor: input.grantedBy,
    reason: input.reason,
    metadata: waiver as unknown as Record<string, unknown>
  });
  return waiver;
}

export function buildGovernanceReport(registryDir: string, policyName: string): GovernanceReport {
  const index = readIndex(registryDir);
  const entries = index.entries
    .filter((entry) => entry.policyName === policyName)
    .sort((left, right) => left.version.localeCompare(right.version, undefined, { numeric: true, sensitivity: 'base' }));
  const timeline = readGovernanceEvents(registryDir, policyName);
  const activeWaivers = timeline
    .filter((event) => event.type === 'waiver_granted')
    .map((event) => event.metadata as unknown as GovernanceWaiver)
    .filter((waiver) => waiver && computeWaiverStatus(waiver.expiresAt) === 'active');

  const entryReports = entries.map((entry) => {
    const sod = evaluateSeparationOfDuties({
      proposedBy: entry.promotion?.proposedBy,
      approvedBy: entry.promotion?.approvedBy,
      promotedBy: entry.promotion?.promotedBy
    });
    return {
      version: entry.version,
      stage: entry.manifestStage,
      proposedBy: entry.promotion?.proposedBy,
      approvedBy: entry.promotion?.approvedBy ?? [],
      promotedBy: entry.promotion?.promotedBy,
      approvedAt: entry.promotion?.approvedAt,
      changeReason: entry.promotion?.changeReason,
      separationOfDuties: sod
    };
  });

  return {
    schemaVersion: 'aipc.governance-report.v0.1',
    policyName,
    latestVersion: entries.at(-1)?.version,
    entries: entryReports,
    activeWaivers,
    timeline,
    summary: {
      totalEntries: entryReports.length,
      productionEntries: entryReports.filter((entry) => entry.stage === 'production').length,
      activeWaivers: activeWaivers.length,
      hasSeparationOfDutiesViolations: entryReports.some((entry) => entry.separationOfDuties.status === 'violation')
    }
  };
}

function persistRegistryEntry(root: string, entry: RegistryEntry): void {
  const refPath = join(root, 'refs', sanitizePath(entry.policyName), `${entry.version}.json`);
  const objectEntryPath = join(root, 'objects', entry.artifactHash, 'entry.json');
  mkdirSync(join(root, 'refs', sanitizePath(entry.policyName)), { recursive: true });
  writeFileSync(refPath, `${JSON.stringify(entry, null, 2)}\n`, 'utf8');
  writeFileSync(objectEntryPath, `${JSON.stringify(entry, null, 2)}\n`, 'utf8');
  const index = readIndex(root);
  const nextEntries = index.entries
    .filter((item) => !(item.policyName === entry.policyName && item.version === entry.version))
    .concat(entry)
    .sort((left, right) => `${left.policyName}@${left.version}`.localeCompare(`${right.policyName}@${right.version}`));
  writeFileSync(join(root, 'index.json'), `${JSON.stringify({ ...index, entries: nextEntries }, null, 2)}\n`, 'utf8');
}

function normalizePromotionPatch(patch: PromotionPatch) {
  return {
    stage: patch.stage,
    proposedBy: patch.proposedBy?.trim() || undefined,
    approvedBy: [...new Set((patch.approvedBy ?? []).map((item) => item.trim()).filter(Boolean))].sort(),
    approvedAt: patch.approvedAt,
    promotedBy: patch.promotedBy?.trim() || undefined,
    changeReason: patch.changeReason?.trim() || undefined,
    promotionTicket: patch.promotionTicket?.trim() || undefined,
    rollbackOf: patch.rollbackOf?.trim() || undefined
  };
}

function buildEventId(policyName: string, version: string, type: GovernanceEventType, occurredAt: string): string {
  return `${sanitizePath(policyName)}-${sanitizePath(version)}-${sanitizePath(type)}-${occurredAt.replace(/[^0-9TZ]/g, '')}`;
}

function buildWaiverId(policyName: string, version: string, scope: string, grantedBy: string, expiresAt?: string): string {
  return `${sanitizePath(policyName)}-${sanitizePath(version)}-waiver-${sanitizePath(scope)}-${sanitizePath(grantedBy)}-${sanitizePath(expiresAt ?? 'open')}`;
}

function computeWaiverStatus(expiresAt?: string): GovernanceWaiver['status'] {
  if (!expiresAt) return 'active';
  const expiry = Date.parse(expiresAt);
  if (Number.isNaN(expiry)) return 'active';
  return expiry > Date.now() ? 'active' : 'expired';
}

function sanitizePath(value: string): string {
  return value.replace(/[^a-zA-Z0-9_\-]+/g, '_').replace(/^_+|_+$/g, '') || 'value';
}
