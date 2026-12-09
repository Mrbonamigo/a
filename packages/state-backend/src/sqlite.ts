import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { AipcStateFile, readState, writeState } from './index';
import { sha256Stable } from './object-storage-contract';

export interface CanonicalStateEntity {
  name: 'Policy' | 'PolicyVersion' | 'Plan' | 'ApplyEvent' | 'DriftReport' | 'RuntimeDecision' | 'LedgerCheckpoint' | 'EvidenceBundle' | 'UserRole' | 'ExportJob' | 'IntegrationTarget';
  tableName: string;
  purpose: string;
  checksumFields: string[];
}

export interface SqliteBackendProfile {
  schemaVersion: 'aipc.sqlite-backend-profile.v1';
  generatedAt: string;
  root: string;
  databasePath: string;
  schemaHash: string;
  driverMode: 'sql-contract-plus-json-state';
  entities: CanonicalStateEntity[];
  notes: string[];
}

export interface SeededDemoStateSummary {
  schemaVersion: 'aipc.seed-demo-summary.v1';
  generatedAt: string;
  backend: 'sqlite-local-demo';
  stateDir: string;
  policyCount: number;
  agentCount: number;
  governedToolCount: number;
  evidenceBundleCount: number;
  stateHash: string;
}

export function canonicalStateEntities(): CanonicalStateEntity[] {
  return [
    { name: 'Policy', tableName: 'policies', purpose: 'Stable policy identity and current version pointer.', checksumFields: ['policy_name', 'current_version_id'] },
    { name: 'PolicyVersion', tableName: 'policy_versions', purpose: 'Immutable compiled policy source, manifest and version metadata.', checksumFields: ['source_hash', 'manifest_hash', 'artifact_hash'] },
    { name: 'Plan', tableName: 'plans', purpose: 'Policy lifecycle plan/apply/rollback review artifact.', checksumFields: ['plan_hash', 'candidate_manifest_hash'] },
    { name: 'ApplyEvent', tableName: 'apply_events', purpose: 'Auditable apply, rollback, suspend and drift events.', checksumFields: ['event_hash', 'previous_event_hash'] },
    { name: 'DriftReport', tableName: 'drift_reports', purpose: 'Runtime/source/state drift result with remediation guidance.', checksumFields: ['state_hash', 'runtime_hash'] },
    { name: 'RuntimeDecision', tableName: 'runtime_decisions', purpose: 'PDP and MCP runtime decision trace.', checksumFields: ['decision_hash', 'policy_hash'] },
    { name: 'LedgerCheckpoint', tableName: 'ledger_checkpoints', purpose: 'Tamper-evident checkpoint over governance events.', checksumFields: ['checkpoint_hash', 'previous_checkpoint_hash'] },
    { name: 'EvidenceBundle', tableName: 'evidence_bundles', purpose: 'Buyer/CISO/legal/platform/regulator export bundle index.', checksumFields: ['bundle_hash', 'redaction_profile'] },
    { name: 'UserRole', tableName: 'user_roles', purpose: 'Review/demo RBAC role assignments.', checksumFields: ['subject', 'role'] },
    { name: 'ExportJob', tableName: 'export_jobs', purpose: 'Evidence/export job status and checksum metadata.', checksumFields: ['export_hash', 'artifact_manifest_hash'] },
    { name: 'IntegrationTarget', tableName: 'integration_targets', purpose: 'Runtime, MCP, SIEM, KMS and object-storage integration target records.', checksumFields: ['target_key', 'config_hash'] }
  ];
}

export function buildSqliteSchemaSql(): string {
  return `-- AIPC local/offline SQLite profile schema.\nPRAGMA foreign_keys = ON;\n\nCREATE TABLE IF NOT EXISTS policies (\n  id TEXT PRIMARY KEY,\n  policy_name TEXT NOT NULL UNIQUE,\n  current_version_id TEXT,\n  previous_version_id TEXT,\n  created_at TEXT NOT NULL,\n  updated_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS policy_versions (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT NOT NULL REFERENCES policies(id),\n  version TEXT NOT NULL,\n  stage TEXT NOT NULL,\n  source_hash TEXT NOT NULL,\n  manifest_hash TEXT NOT NULL,\n  artifact_hash TEXT NOT NULL,\n  artifact_manifest_json TEXT NOT NULL,\n  created_at TEXT NOT NULL,\n  UNIQUE(policy_id, version)\n);\n\nCREATE TABLE IF NOT EXISTS plans (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT NOT NULL REFERENCES policies(id),\n  from_version TEXT,\n  to_version TEXT NOT NULL,\n  status TEXT NOT NULL,\n  plan_hash TEXT NOT NULL,\n  candidate_manifest_hash TEXT NOT NULL,\n  approval_required INTEGER NOT NULL DEFAULT 0,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS apply_events (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT REFERENCES policies(id),\n  event_type TEXT NOT NULL,\n  actor TEXT,\n  reason TEXT,\n  event_hash TEXT NOT NULL,\n  previous_event_hash TEXT,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS drift_reports (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT REFERENCES policies(id),\n  severity TEXT NOT NULL,\n  state_hash TEXT,\n  runtime_hash TEXT,\n  report_json TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS runtime_decisions (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT REFERENCES policies(id),\n  final_effect TEXT NOT NULL,\n  policy_hash TEXT NOT NULL,\n  decision_hash TEXT NOT NULL,\n  trace_id TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS ledger_checkpoints (\n  id TEXT PRIMARY KEY,\n  checkpoint_hash TEXT NOT NULL,\n  previous_checkpoint_hash TEXT,\n  event_count INTEGER NOT NULL,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS evidence_bundles (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT REFERENCES policies(id),\n  persona TEXT NOT NULL,\n  redaction_profile TEXT NOT NULL,\n  bundle_hash TEXT NOT NULL,\n  artifact_key TEXT NOT NULL,\n  missing_evidence_count INTEGER NOT NULL DEFAULT 0,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS user_roles (\n  subject TEXT PRIMARY KEY,\n  role TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS export_jobs (\n  id TEXT PRIMARY KEY,\n  profile TEXT NOT NULL,\n  status TEXT NOT NULL,\n  export_hash TEXT,\n  artifact_manifest_hash TEXT,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS integration_targets (\n  id TEXT PRIMARY KEY,\n  target_key TEXT NOT NULL UNIQUE,\n  target_kind TEXT NOT NULL,\n  config_hash TEXT NOT NULL,\n  status TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n`;
}

export function createSqliteBackendProfile(root: string): SqliteBackendProfile {
  const resolved = resolve(root);
  mkdirSync(resolved, { recursive: true });
  const schema = buildSqliteSchemaSql();
  const databasePath = join(resolved, 'aipc-demo.sqlite');
  const profile: SqliteBackendProfile = {
    schemaVersion: 'aipc.sqlite-backend-profile.v1',
    generatedAt: new Date().toISOString(),
    root: resolved,
    databasePath,
    schemaHash: sha256Stable(schema),
    driverMode: 'sql-contract-plus-json-state',
    entities: canonicalStateEntities(),
    notes: [
      'This package avoids native SQLite dependencies; the SQL schema and deterministic JSON state are kept side by side for portable local/offline review.',
      'A buyer can bind the same schema to a real SQLite driver or promote to the Postgres profile without changing AIPC state semantics.'
    ]
  };
  writeFileSync(join(resolved, 'schema.sqlite.sql'), schema, 'utf8');
  writeFileSync(join(resolved, 'sqlite-profile.json'), `${JSON.stringify(profile, null, 2)}\n`, 'utf8');
  if (!existsSync(databasePath)) writeFileSync(databasePath, 'AIPC_SQLITE_PROFILE_PLACEHOLDER\n', 'utf8');
  return profile;
}

export function writeSqliteStateSnapshot(stateDir: string, state: AipcStateFile = readState(stateDir)): string {
  const root = resolve(stateDir);
  mkdirSync(root, { recursive: true });
  const snapshotPath = join(root, 'sqlite-state-snapshot.json');
  writeFileSync(snapshotPath, `${JSON.stringify({ schemaVersion: 'aipc.sqlite-state-snapshot.v1', generatedAt: new Date().toISOString(), state, stateHash: sha256Stable(state) }, null, 2)}\n`, 'utf8');
  return snapshotPath;
}

export function buildSeededDemoSummary(input: { stateDir: string; policyCount: number; agentCount: number; governedToolCount: number; evidenceBundleCount: number }): SeededDemoStateSummary {
  const state = readState(input.stateDir);
  return {
    schemaVersion: 'aipc.seed-demo-summary.v1',
    generatedAt: new Date().toISOString(),
    backend: 'sqlite-local-demo',
    stateDir: resolve(input.stateDir),
    policyCount: input.policyCount,
    agentCount: input.agentCount,
    governedToolCount: input.governedToolCount,
    evidenceBundleCount: input.evidenceBundleCount,
    stateHash: sha256Stable(state)
  };
}

export function initializeEmptyLocalState(stateDir: string): AipcStateFile {
  const now = new Date().toISOString();
  const state: AipcStateFile = { schemaVersion: 'aipc.state.v1', createdAt: now, updatedAt: now, deployments: {}, events: [] };
  writeState(stateDir, state);
  return state;
}
