-- AIPC enterprise state schema starter.
-- SQLite remains the default local demo store. Postgres uses the same logical entities.

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  owner TEXT,
  domain TEXT,
  status TEXT NOT NULL DEFAULT 'draft',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_versions (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id),
  version TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  source_hash TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  stage TEXT NOT NULL,
  promotion_metadata_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(policy_id, version)
);

CREATE TABLE IF NOT EXISTS compiled_artifacts (
  id TEXT PRIMARY KEY,
  policy_version_id TEXT NOT NULL REFERENCES policy_versions(id),
  artifact_type TEXT NOT NULL,
  checksum TEXT NOT NULL,
  storage_uri TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decision_traces (
  id TEXT PRIMARY KEY,
  policy_version_id TEXT NOT NULL REFERENCES policy_versions(id),
  request_id TEXT NOT NULL,
  final_effect TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  trace_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  actor TEXT,
  request_id TEXT,
  payload_hash TEXT NOT NULL,
  payload_redacted_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
