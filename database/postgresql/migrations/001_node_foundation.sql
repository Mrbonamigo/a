CREATE SCHEMA IF NOT EXISTS aipc;

CREATE TABLE IF NOT EXISTS aipc.schema_migrations (
    version text PRIMARY KEY,
    checksum_sha256 text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.policies (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_fingerprint text NOT NULL UNIQUE,
    source_name text NOT NULL,
    source_text text NOT NULL,
    locale text NOT NULL CHECK (locale IN ('pt-BR', 'en-US')),
    compile_result jsonb NOT NULL,
    artifact_sha256 text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.artifacts (
    sha256 text PRIMARY KEY,
    media_type text NOT NULL,
    storage_path text NOT NULL,
    byte_length bigint NOT NULL CHECK (byte_length >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.principals (
    id text PRIMARY KEY,
    display_name text NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.sessions (
    token_sha256 text PRIMARY KEY,
    principal_id text NOT NULL REFERENCES aipc.principals(id),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.jobs (
    id text PRIMARY KEY,
    kind text NOT NULL,
    payload jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz
);

CREATE TABLE IF NOT EXISTS aipc.audit_events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type text NOT NULL,
    actor_id text NOT NULL,
    subject_id text,
    payload jsonb NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE aipc.policies
    DROP CONSTRAINT IF EXISTS policies_artifact_sha256_fkey;
ALTER TABLE aipc.policies
    ADD CONSTRAINT policies_artifact_sha256_fkey
    FOREIGN KEY (artifact_sha256) REFERENCES aipc.artifacts(sha256);
