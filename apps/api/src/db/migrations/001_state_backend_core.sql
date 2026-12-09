-- AIPC migration 001: durable state backend core.
-- Compatible with local SQLite profile after BOOLEAN->INTEGER translation and Postgres enterprise profile as written.
CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  policy_name TEXT NOT NULL UNIQUE,
  current_version_id TEXT,
  previous_version_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_versions (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id),
  version TEXT NOT NULL,
  stage TEXT NOT NULL,
  source_hash TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  artifact_hash TEXT NOT NULL,
  artifact_manifest_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(policy_id, version)
);
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id),
  from_version TEXT,
  to_version TEXT NOT NULL,
  status TEXT NOT NULL,
  plan_hash TEXT NOT NULL,
  candidate_manifest_hash TEXT NOT NULL,
  approval_required BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS apply_events (
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES policies(id),
  event_type TEXT NOT NULL,
  actor TEXT,
  reason TEXT,
  event_hash TEXT NOT NULL,
  previous_event_hash TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS drift_reports (
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES policies(id),
  severity TEXT NOT NULL,
  state_hash TEXT,
  runtime_hash TEXT,
  report_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_decisions (
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES policies(id),
  final_effect TEXT NOT NULL,
  policy_hash TEXT NOT NULL,
  decision_hash TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_checkpoints (
  id TEXT PRIMARY KEY,
  checkpoint_hash TEXT NOT NULL,
  previous_checkpoint_hash TEXT,
  event_count INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_bundles (
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES policies(id),
  persona TEXT NOT NULL,
  redaction_profile TEXT NOT NULL,
  bundle_hash TEXT NOT NULL,
  artifact_key TEXT NOT NULL,
  missing_evidence_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_roles (
  subject TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS export_jobs (
  id TEXT PRIMARY KEY,
  profile TEXT NOT NULL,
  status TEXT NOT NULL,
  export_hash TEXT,
  artifact_manifest_hash TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS integration_targets (
  id TEXT PRIMARY KEY,
  target_key TEXT NOT NULL UNIQUE,
  target_kind TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);
