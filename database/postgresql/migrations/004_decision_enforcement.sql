CREATE TABLE IF NOT EXISTS aipc.decisions (
    decision_id text PRIMARY KEY,
    request_id text NOT NULL,
    principal_id text NOT NULL,
    charter_id text NOT NULL REFERENCES aipc.charters(id),
    effect text NOT NULL CHECK (effect IN ('permit', 'forbid', 'defer', 'quarantine', 'transform', 'rate_limited')),
    nonce text NOT NULL UNIQUE,
    idempotency_key text NOT NULL UNIQUE,
    policy_hash text NOT NULL,
    tool_schema_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    envelope jsonb NOT NULL,
    correctness_proof jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.enforcement_results (
    decision_id text PRIMARY KEY REFERENCES aipc.decisions(decision_id),
    adapter_id text NOT NULL,
    adapter_kind text NOT NULL CHECK (adapter_kind IN ('mcp', 'http', 'kubernetes', 'webhook')),
    outcome text NOT NULL,
    result jsonb NOT NULL,
    enforced_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.enforcement_acknowledgements (
    decision_id text PRIMARY KEY REFERENCES aipc.decisions(decision_id),
    acknowledgement jsonb NOT NULL,
    acknowledged_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS aipc.compensations (
    decision_id text PRIMARY KEY REFERENCES aipc.decisions(decision_id),
    compensation jsonb NOT NULL,
    completed boolean NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.approvals (
    id text PRIMARY KEY,
    decision_id text NOT NULL REFERENCES aipc.decisions(decision_id),
    role text NOT NULL,
    principal_id text,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    expires_at timestamptz NOT NULL,
    record jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS aipc.rate_limit_counters (
    principal_id text NOT NULL,
    action text NOT NULL,
    window_started_at timestamptz NOT NULL,
    window_seconds bigint NOT NULL CHECK (window_seconds > 0),
    current_count bigint NOT NULL CHECK (current_count >= 0),
    limit_count bigint NOT NULL CHECK (limit_count >= 0),
    PRIMARY KEY (principal_id, action, window_started_at)
);

CREATE INDEX IF NOT EXISTS decisions_principal_created_idx ON aipc.decisions(principal_id, created_at DESC);
CREATE INDEX IF NOT EXISTS decisions_expiry_idx ON aipc.decisions(expires_at);
CREATE INDEX IF NOT EXISTS enforcement_outcome_idx ON aipc.enforcement_results(outcome, enforced_at DESC);
