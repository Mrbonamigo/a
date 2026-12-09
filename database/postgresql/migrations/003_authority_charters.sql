CREATE TABLE IF NOT EXISTS aipc.identities (
    principal_id text PRIMARY KEY,
    principal_kind text NOT NULL CHECK (principal_kind IN ('human', 'workload', 'service')),
    provider text NOT NULL,
    provider_subject text NOT NULL,
    active boolean NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (provider, provider_subject)
);

CREATE TABLE IF NOT EXISTS aipc.charters (
    id text PRIMARY KEY,
    version text NOT NULL,
    principal_id text NOT NULL REFERENCES aipc.identities(principal_id),
    owner_id text NOT NULL,
    sponsor_id text NOT NULL,
    purpose text NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'active', 'suspended', 'revoked', 'expired')),
    disposition text NOT NULL CHECK (disposition IN ('permit', 'quarantine', 'forbid')),
    verifiable boolean NOT NULL,
    content_sha256 text NOT NULL,
    record jsonb NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX IF NOT EXISTS charters_active_principal_unique
    ON aipc.charters(principal_id)
    WHERE status = 'active';

CREATE TABLE IF NOT EXISTS aipc.delegation_grants (
    id text PRIMARY KEY,
    delegator_id text NOT NULL,
    delegate_id text NOT NULL,
    capabilities jsonb NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    record jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS aipc.revocations (
    id text PRIMARY KEY,
    subject_id text NOT NULL,
    issuer_id text NOT NULL,
    reason text NOT NULL,
    issued_at timestamptz NOT NULL,
    effective_at timestamptz NOT NULL,
    record jsonb NOT NULL
);

CREATE INDEX IF NOT EXISTS charters_principal_status_idx
    ON aipc.charters(principal_id, status);
CREATE INDEX IF NOT EXISTS grants_delegate_expiry_idx
    ON aipc.delegation_grants(delegate_id, expires_at);
CREATE INDEX IF NOT EXISTS revocations_subject_effective_idx
    ON aipc.revocations(subject_id, effective_at);

