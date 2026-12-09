import { createHash } from 'crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { ComplianceReport, NormalizedManifest, PromotionStage } from '../../aipl-ast/src';
import { PermissionGraph, RuntimeConfigArtifact, UiMetadataArtifact } from '../../graph-engine/src';
import { PlanArtifact, PlanCurrentSnapshot, verifyPlanHash } from '../../plan-engine/src';

export interface StatePolicyVersion {
  version: string;
  stateVersion: string;
  stage?: PromotionStage | string;
  appliedAt: string;
  appliedBy?: string;
  changeReason?: string;
  planHash: string;
  manifestHash: string;
  artifactHash: string;
  artifactDir: string;
  sourceName?: string;
  manifest: NormalizedManifest;
  complianceReport: ComplianceReport;
  graph?: PermissionGraph;
  runtimeConfig?: RuntimeConfigArtifact;
  uiMetadata?: UiMetadataArtifact;
  rego?: string;
}

export interface StateSuspension {
  target: string;
  reason: string;
  suspendedBy: string;
  suspendedAt: string;
  status: 'active' | 'cleared';
}

export interface StateEvent {
  eventId: string;
  type: 'apply' | 'rollback' | 'drift' | 'suspend' | 'lock_acquired' | 'lock_released';
  occurredAt: string;
  policyName?: string;
  version?: string;
  actor?: string;
  reason?: string;
  metadata?: Record<string, unknown>;
}

export interface PolicyDeploymentState {
  policyName: string;
  currentVersion?: string;
  previousVersion?: string;
  versions: StatePolicyVersion[];
  suspendedTargets: StateSuspension[];
}

export interface AipcStateFile {
  schemaVersion: 'aipc.state.v1';
  createdAt: string;
  updatedAt: string;
  deployments: Record<string, PolicyDeploymentState>;
  events: StateEvent[];
}

export interface ApplyPlanInput {
  stateDir: string;
  plan: PlanArtifact;
  approvedBy?: string[];
  changeReason?: string;
  actor?: string;
}

export interface ApplyPlanResult {
  ok: true;
  deployment: PolicyDeploymentState;
  appliedVersion: StatePolicyVersion;
  event: StateEvent;
  statePath: string;
}

export interface RollbackInput {
  stateDir: string;
  policyName: string;
  toVersion?: string;
  approvedBy?: string[];
  changeReason: string;
  actor?: string;
}

export interface RollbackResult {
  ok: true;
  deployment: PolicyDeploymentState;
  fromVersion: string;
  toVersion: string;
  event: StateEvent;
  rollbackEvidencePath: string;
}

export interface DriftReport {
  schemaVersion: 'aipc.drift-report.v1';
  generatedAt: string;
  policyName: string;
  stateVersion?: string;
  sourceVersion: string;
  severity: 'none' | 'warning' | 'critical';
  checks: Array<{
    name: string;
    status: 'match' | 'drift' | 'missing' | 'unchecked';
    message: string;
    expectedHash?: string;
    actualHash?: string;
  }>;
  remediation: string[];
}

export function readState(stateDir: string): AipcStateFile {
  const root = resolve(stateDir);
  const statePath = join(root, 'state.json');
  if (!existsSync(statePath)) {
    const now = new Date().toISOString();
    return { schemaVersion: 'aipc.state.v1', createdAt: now, updatedAt: now, deployments: {}, events: [] };
  }
  return JSON.parse(readFileSync(statePath, 'utf8')) as AipcStateFile;
}

export function writeState(stateDir: string, state: AipcStateFile): string {
  const root = resolve(stateDir);
  mkdirSync(root, { recursive: true });
  state.updatedAt = new Date().toISOString();
  const statePath = join(root, 'state.json');
  writeFileSync(statePath, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
  return statePath;
}

export function getCurrentSnapshot(stateDir: string, policyName: string): PlanCurrentSnapshot | undefined {
  const state = readState(stateDir);
  const deployment = state.deployments[policyName];
  if (!deployment?.currentVersion) return undefined;
  const version = deployment.versions.find((item) => item.version === deployment.currentVersion);
  if (!version) return undefined;
  return stateVersionToSnapshot(policyName, version);
}

export function listDeploymentVersions(stateDir: string, policyName: string): StatePolicyVersion[] {
  const state = readState(stateDir);
  return [...(state.deployments[policyName]?.versions ?? [])];
}

export function applyPlan(input: ApplyPlanInput): ApplyPlanResult {
  const verification = verifyPlanHash(input.plan);
  if (!verification.ok) {
    throw new Error(`Plan hash mismatch. Expected ${verification.expected}, received ${verification.actual}.`);
  }
  if (input.plan.status === 'blocked') {
    throw new Error('Cannot apply a blocked plan. Run a new plan after remediating blockers.');
  }
  if (String(input.plan.stage) === 'production' && ((input.approvedBy ?? []).length === 0 || !input.changeReason?.trim())) {
    throw new Error('Production apply requires --approved-by and --change-reason.');
  }

  const lock = acquireStateLock(input.stateDir, input.actor ?? input.approvedBy?.[0] ?? 'aipc-apply');
  try {
    const state = readState(input.stateDir);
    const deployment = ensureDeployment(state, input.plan.policyName);
    const previousVersion = deployment.currentVersion;
    const artifactDir = writeAppliedArtifacts(input.stateDir, input.plan);
    const appliedVersion: StatePolicyVersion = {
      version: input.plan.toVersion,
      stateVersion: buildStateVersion(input.plan),
      stage: input.plan.stage,
      appliedAt: new Date().toISOString(),
      appliedBy: input.actor ?? input.approvedBy?.[0],
      changeReason: input.changeReason,
      planHash: input.plan.planHash,
      manifestHash: input.plan.summary.candidateManifestHash,
      artifactHash: input.plan.summary.candidateArtifactHash,
      artifactDir,
      sourceName: input.plan.sourceName,
      manifest: input.plan.candidateArtifacts.manifest,
      complianceReport: input.plan.candidateArtifacts.complianceReport,
      graph: input.plan.candidateArtifacts.graph,
      runtimeConfig: input.plan.candidateArtifacts.runtimeConfig,
      uiMetadata: input.plan.candidateArtifacts.uiMetadata,
      rego: input.plan.candidateArtifacts.rego
    };
    deployment.versions = deployment.versions.filter((item) => item.version !== appliedVersion.version);
    deployment.versions.push(appliedVersion);
    deployment.versions.sort((left, right) => left.version.localeCompare(right.version, undefined, { numeric: true, sensitivity: 'base' }));
    deployment.previousVersion = previousVersion;
    deployment.currentVersion = appliedVersion.version;
    const event = appendStateEvent(state, {
      type: 'apply',
      policyName: input.plan.policyName,
      version: appliedVersion.version,
      actor: input.actor ?? input.approvedBy?.[0] ?? 'aipc-apply',
      reason: input.changeReason,
      metadata: {
        planHash: input.plan.planHash,
        approvedBy: input.approvedBy ?? [],
        previousVersion,
        artifactHash: appliedVersion.artifactHash
      }
    });
    const statePath = writeState(input.stateDir, state);
    return { ok: true, deployment, appliedVersion, event, statePath };
  } finally {
    releaseStateLock(input.stateDir, lock.lockId, input.actor ?? 'aipc-apply');
  }
}

export function rollbackState(input: RollbackInput): RollbackResult {
  if (!input.changeReason?.trim()) {
    throw new Error('Rollback requires --change-reason.');
  }
  const lock = acquireStateLock(input.stateDir, input.actor ?? input.approvedBy?.[0] ?? 'aipc-rollback');
  try {
    const state = readState(input.stateDir);
    const deployment = state.deployments[input.policyName];
    if (!deployment?.currentVersion) throw new Error(`No current state found for policy '${input.policyName}'.`);
    const fromVersion = deployment.currentVersion;
    const targetVersion = input.toVersion ?? deployment.previousVersion;
    if (!targetVersion) throw new Error(`No rollback target available for policy '${input.policyName}'.`);
    const target = deployment.versions.find((item) => item.version === targetVersion);
    if (!target) throw new Error(`Rollback target '${targetVersion}' does not exist in state.`);
    deployment.previousVersion = fromVersion;
    deployment.currentVersion = targetVersion;
    const event = appendStateEvent(state, {
      type: 'rollback',
      policyName: input.policyName,
      version: targetVersion,
      actor: input.actor ?? input.approvedBy?.[0] ?? 'aipc-rollback',
      reason: input.changeReason,
      metadata: { fromVersion, toVersion: targetVersion, approvedBy: input.approvedBy ?? [] }
    });
    const evidenceDir = join(resolve(input.stateDir), 'evidence', sanitizePath(input.policyName));
    mkdirSync(evidenceDir, { recursive: true });
    const rollbackEvidencePath = join(evidenceDir, `rollback-${sanitizePath(fromVersion)}-to-${sanitizePath(targetVersion)}.json`);
    writeFileSync(rollbackEvidencePath, `${JSON.stringify({ schemaVersion: 'aipc.rollback-evidence.v1', event, fromVersion, toVersion: targetVersion, target }, null, 2)}\n`, 'utf8');
    writeState(input.stateDir, state);
    return { ok: true, deployment, fromVersion, toVersion: targetVersion, event, rollbackEvidencePath };
  } finally {
    releaseStateLock(input.stateDir, lock.lockId, input.actor ?? 'aipc-rollback');
  }
}

export function buildDriftReport(input: { stateDir: string; manifest: NormalizedManifest; runtimeArtifact?: unknown }): DriftReport {
  const current = getCurrentSnapshot(input.stateDir, input.manifest.policyName);
  const sourceHash = sha256Json(input.manifest);
  const checks: DriftReport['checks'] = [];
  if (!current) {
    checks.push({ name: 'state-current-version', status: 'missing', message: 'No applied state exists for this policy.' });
  } else {
    checks.push({
      name: 'source-vs-state-manifest',
      status: current.manifestHash === sourceHash ? 'match' : 'drift',
      message: current.manifestHash === sourceHash ? 'Source manifest matches applied state.' : 'Source policy compiles to a manifest different from applied state.',
      expectedHash: current.manifestHash,
      actualHash: sourceHash
    });
    checks.push({
      name: 'source-version-vs-state-version',
      status: current.version === input.manifest.version ? 'match' : 'drift',
      message: current.version === input.manifest.version ? 'Source version matches applied state version.' : `Source version ${input.manifest.version} differs from state version ${current.version}.`
    });
  }

  if (input.runtimeArtifact) {
    const runtimeRecord = input.runtimeArtifact as Record<string, unknown>;
    const runtimeManifest = (runtimeRecord.schemaVersion === 'aipc.manifest.v0.5' ? runtimeRecord : runtimeRecord.manifest) as NormalizedManifest | undefined;
    const runtimeHash = runtimeManifest ? sha256Json(runtimeManifest) : typeof runtimeRecord.manifestHash === 'string' ? runtimeRecord.manifestHash : undefined;
    checks.push({
      name: 'runtime-loaded-artifact',
      status: !runtimeHash || !current?.manifestHash ? 'unchecked' : runtimeHash === current.manifestHash ? 'match' : 'drift',
      message: !runtimeHash ? 'Runtime artifact did not include manifest or manifestHash.' : runtimeHash === current?.manifestHash ? 'Runtime artifact matches applied state.' : 'Runtime artifact differs from applied state.',
      expectedHash: current?.manifestHash,
      actualHash: runtimeHash
    });
  } else {
    checks.push({ name: 'runtime-loaded-artifact', status: 'unchecked', message: 'No runtime artifact was provided for drift comparison.' });
  }

  const driftCount = checks.filter((check) => check.status === 'drift').length;
  const missingCount = checks.filter((check) => check.status === 'missing').length;
  const report: DriftReport = {
    schemaVersion: 'aipc.drift-report.v1',
    generatedAt: new Date().toISOString(),
    policyName: input.manifest.policyName,
    stateVersion: current?.version,
    sourceVersion: input.manifest.version,
    severity: driftCount > 0 ? 'critical' : missingCount > 0 ? 'warning' : 'none',
    checks,
    remediation: driftCount > 0
      ? ['Run aipc plan against the intended source.', 'Apply the reviewed plan or rollback the runtime/state mismatch.', 'Record change reason and approver metadata for production.']
      : missingCount > 0
        ? ['Apply an initial governed plan before relying on drift protection.']
        : ['No remediation required.']
  };
  const state = readState(input.stateDir);
  appendStateEvent(state, {
    type: 'drift',
    policyName: input.manifest.policyName,
    version: current?.version,
    actor: 'aipc-drift',
    metadata: { severity: report.severity, checks: report.checks }
  });
  writeState(input.stateDir, state);
  return report;
}

export function suspendTarget(input: { stateDir: string; policyName: string; target?: string; reason: string; actor?: string }): StateSuspension {
  if (!input.reason?.trim()) throw new Error('Suspend requires --reason.');
  const state = readState(input.stateDir);
  const deployment = ensureDeployment(state, input.policyName);
  const suspension: StateSuspension = {
    target: input.target ?? `policy:${input.policyName}`,
    reason: input.reason,
    suspendedBy: input.actor ?? 'aipc-suspend',
    suspendedAt: new Date().toISOString(),
    status: 'active'
  };
  deployment.suspendedTargets.push(suspension);
  appendStateEvent(state, {
    type: 'suspend',
    policyName: input.policyName,
    version: deployment.currentVersion,
    actor: suspension.suspendedBy,
    reason: input.reason,
    metadata: { target: suspension.target }
  });
  writeState(input.stateDir, state);
  return suspension;
}

export function stateVersionToSnapshot(policyName: string, version: StatePolicyVersion): PlanCurrentSnapshot {
  return {
    policyName,
    version: version.version,
    stage: version.stage,
    manifest: version.manifest,
    complianceReport: version.complianceReport,
    graph: version.graph,
    manifestHash: version.manifestHash,
    artifactHash: version.artifactHash,
    appliedAt: version.appliedAt,
    planHash: version.planHash
  };
}

function ensureDeployment(state: AipcStateFile, policyName: string): PolicyDeploymentState {
  state.deployments[policyName] ??= { policyName, versions: [], suspendedTargets: [] };
  return state.deployments[policyName];
}

function writeAppliedArtifacts(stateDir: string, plan: PlanArtifact): string {
  const artifactDir = join(resolve(stateDir), 'policies', sanitizePath(plan.policyName), sanitizePath(plan.toVersion));
  mkdirSync(artifactDir, { recursive: true });
  const files: Array<[string, unknown]> = [
    ['plan.json', plan],
    ['manifest.json', plan.candidateArtifacts.manifest],
    ['compliance-report.json', plan.candidateArtifacts.complianceReport],
    ['graph.json', plan.candidateArtifacts.graph],
    ['runtime-config.json', plan.candidateArtifacts.runtimeConfig],
    ['ui-metadata.json', plan.candidateArtifacts.uiMetadata],
    ['compile-report.json', plan.candidateArtifacts.compileReport],
    ['risk-metadata.json', plan.candidateArtifacts.riskMetadata],
    ['schema-contracts-report.json', plan.candidateArtifacts.schemaReport]
  ];
  for (const [fileName, payload] of files) {
    writeFileSync(join(artifactDir, fileName), `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  }
  writeFileSync(join(artifactDir, 'policy.rego'), `${plan.candidateArtifacts.rego}\n`, 'utf8');
  return artifactDir;
}

function acquireStateLock(stateDir: string, actor: string): { lockId: string; path: string } {
  const root = resolve(stateDir);
  mkdirSync(root, { recursive: true });
  const lockPath = join(root, 'state.lock.json');
  if (existsSync(lockPath)) {
    const existing = JSON.parse(readFileSync(lockPath, 'utf8')) as Record<string, unknown>;
    throw new Error(`State is locked by ${String(existing.actor ?? 'unknown')} since ${String(existing.acquiredAt ?? 'unknown')}.`);
  }
  const lock = { lockId: `lock_${sha256(`${actor}:${Date.now()}`).slice(0, 12)}`, actor, acquiredAt: new Date().toISOString() };
  writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`, 'utf8');
  const state = readState(stateDir);
  appendStateEvent(state, { type: 'lock_acquired', actor, metadata: lock });
  writeState(stateDir, state);
  return { lockId: lock.lockId, path: lockPath };
}

function releaseStateLock(stateDir: string, lockId: string, actor: string): void {
  const lockPath = join(resolve(stateDir), 'state.lock.json');
  if (existsSync(lockPath)) rmSync(lockPath, { force: true });
  const state = readState(stateDir);
  appendStateEvent(state, { type: 'lock_released', actor, metadata: { lockId } });
  writeState(stateDir, state);
}

function appendStateEvent(state: AipcStateFile, event: Omit<StateEvent, 'eventId' | 'occurredAt'>): StateEvent {
  const occurredAt = new Date().toISOString();
  const finalized: StateEvent = {
    eventId: `evt_${sha256(`${event.type}:${event.policyName ?? ''}:${event.version ?? ''}:${occurredAt}:${state.events.length}`).slice(0, 16)}`,
    occurredAt,
    ...event
  };
  state.events.push(finalized);
  return finalized;
}

function buildStateVersion(plan: PlanArtifact): string {
  return `state_${sha256(`${plan.planHash}:${plan.summary.candidateArtifactHash}`).slice(0, 16)}`;
}

function sha256Json(input: unknown): string {
  return sha256(stableStringify(input));
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(',')}}`;
}

function sanitizePath(value: string): string {
  return value.replace(/[^a-zA-Z0-9_\-]+/g, '_').replace(/^_+|_+$/g, '') || 'item';
}

export * from './object-storage-contract';
export * from './artifact-store';
export * from './sqlite';
export * from './postgres';
