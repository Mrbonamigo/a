-- AIPC canonical state schema v1.
-- Same entity model is rendered for SQLite local demo and Postgres enterprise profile.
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
