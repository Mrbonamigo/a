-- 007_security_hardening.sql
-- Enforce database/schema/table ownership by aipc_owner / aipc_admin,
-- least-privilege grants for aipc_node, and BEFORE TRUNCATE + BEFORE UPDATE OR DELETE
-- append-only guards on ledger, audit, attestation, telemetry, and measure report tables.

CREATE TABLE IF NOT EXISTS aipc.decision_policies (
    policy_id text PRIMARY KEY,
    source_fingerprint text REFERENCES aipc.policies(source_fingerprint),
    semantic_hash text NOT NULL,
    rules_sha256 text NOT NULL,
    policy jsonb NOT NULL,
    registered_by text NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE aipc.decisions
    ADD COLUMN IF NOT EXISTS request_fingerprint text;

CREATE TABLE IF NOT EXISTS aipc.charter_budget_usage (
    charter_id text NOT NULL,
    budget_id text NOT NULL,
    window_bucket bigint NOT NULL,
    used_amount bigint NOT NULL DEFAULT 0 CHECK (used_amount >= 0),
    PRIMARY KEY (charter_id, budget_id, window_bucket)
);

CREATE TABLE IF NOT EXISTS aipc.principal_roles (
    principal_id text NOT NULL REFERENCES aipc.principals(id),
    role text NOT NULL CHECK (
        role IN (
            'agent',
            'enforcement_gateway',
            'charter_authority',
            'policy_admin',
            'independent_verifier',
            'auditor',
            'operator'
        )
    ),
    PRIMARY KEY (principal_id, role)
);

DO $$
DECLARE
    owner_role text;
    tbl record;
    seq record;
    fn record;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aipc_owner') THEN
        owner_role := 'aipc_owner';
    ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aipc_admin') THEN
        owner_role := 'aipc_admin';
    ELSE
        owner_role := current_user;
    END IF;

    EXECUTE format('ALTER DATABASE %I OWNER TO %I', current_database(), owner_role);
    EXECUTE format('ALTER SCHEMA aipc OWNER TO %I', owner_role);

    FOR tbl IN
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'aipc'
    LOOP
        EXECUTE format('ALTER TABLE aipc.%I OWNER TO %I', tbl.tablename, owner_role);
    END LOOP;

    FOR seq IN
        SELECT sequence_name
        FROM information_schema.sequences
        WHERE sequence_schema = 'aipc'
    LOOP
        EXECUTE format('ALTER SEQUENCE aipc.%I OWNER TO %I', seq.sequence_name, owner_role);
    END LOOP;

    FOR fn IN
        SELECT p.oid::regprocedure AS sig
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'aipc'
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', fn.sig, owner_role);
    END LOOP;
END $$;

CREATE OR REPLACE FUNCTION aipc.reject_append_only_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'AIPC-EVIDENCE-APPEND-ONLY: append-only ledger violation (% on %.%)',
        TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME;
END $$;

DROP TRIGGER IF EXISTS evidence_update_guard ON aipc.evidence_ledger;
CREATE TRIGGER evidence_update_guard
BEFORE UPDATE OR DELETE ON aipc.evidence_ledger
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS evidence_truncate_guard ON aipc.evidence_ledger;
CREATE TRIGGER evidence_truncate_guard
BEFORE TRUNCATE ON aipc.evidence_ledger
FOR EACH STATEMENT EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS audit_events_update_guard ON aipc.audit_events;
CREATE TRIGGER audit_events_update_guard
BEFORE UPDATE OR DELETE ON aipc.audit_events
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS audit_events_truncate_guard ON aipc.audit_events;
CREATE TRIGGER audit_events_truncate_guard
BEFORE TRUNCATE ON aipc.audit_events
FOR EACH STATEMENT EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS evidence_attestations_update_guard ON aipc.evidence_attestations;
CREATE TRIGGER evidence_attestations_update_guard
BEFORE UPDATE OR DELETE ON aipc.evidence_attestations
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS evidence_attestations_truncate_guard ON aipc.evidence_attestations;
CREATE TRIGGER evidence_attestations_truncate_guard
BEFORE TRUNCATE ON aipc.evidence_attestations
FOR EACH STATEMENT EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS governance_telemetry_update_guard ON aipc.governance_telemetry;
CREATE TRIGGER governance_telemetry_update_guard
BEFORE UPDATE OR DELETE ON aipc.governance_telemetry
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS governance_telemetry_truncate_guard ON aipc.governance_telemetry;
CREATE TRIGGER governance_telemetry_truncate_guard
BEFORE TRUNCATE ON aipc.governance_telemetry
FOR EACH STATEMENT EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS measure_reports_update_guard ON aipc.measure_reports;
CREATE TRIGGER measure_reports_update_guard
BEFORE UPDATE OR DELETE ON aipc.measure_reports
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

DROP TRIGGER IF EXISTS measure_reports_truncate_guard ON aipc.measure_reports;
CREATE TRIGGER measure_reports_truncate_guard
BEFORE TRUNCATE ON aipc.measure_reports
FOR EACH STATEMENT EXECUTE FUNCTION aipc.reject_append_only_mutation();

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM aipc_node;
REVOKE ALL ON SCHEMA aipc FROM PUBLIC;
REVOKE CREATE ON SCHEMA aipc FROM aipc_node;
GRANT USAGE ON SCHEMA aipc TO aipc_node;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA aipc FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA aipc FROM aipc_node;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA aipc FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA aipc FROM aipc_node;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA aipc TO aipc_node;

GRANT SELECT ON TABLE aipc.schema_migrations TO aipc_node;

-- Strictly append-only tables: SELECT and INSERT only; UPDATE, DELETE, TRUNCATE explicitly revoked.
GRANT SELECT, INSERT ON TABLE
    aipc.evidence_ledger,
    aipc.audit_events,
    aipc.evidence_attestations,
    aipc.governance_telemetry,
    aipc.measure_reports
TO aipc_node;

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE
    aipc.evidence_ledger,
    aipc.audit_events,
    aipc.evidence_attestations,
    aipc.governance_telemetry,
    aipc.measure_reports
FROM aipc_node;

-- Operational insert/read-only tables.
GRANT SELECT, INSERT ON TABLE
    aipc.artifacts,
    aipc.decisions,
    aipc.revocations,
    aipc.evidence_incident_links,
    aipc.principal_roles
TO aipc_node;

-- Operational upsert/update tables (no DELETE, no TRUNCATE, no DDL).
GRANT SELECT, INSERT, UPDATE ON TABLE
    aipc.policies,
    aipc.decision_policies,
    aipc.principals,
    aipc.sessions,
    aipc.jobs,
    aipc.identities,
    aipc.charters,
    aipc.charter_budget_usage,
    aipc.delegation_grants,
    aipc.enforcement_results,
    aipc.enforcement_acknowledgements,
    aipc.compensations,
    aipc.approvals,
    aipc.rate_limit_counters,
    aipc.claim_ledger,
    aipc.proof_bundles,
    aipc.legacy_ledger_migration,
    aipc.assurance_measure_bindings
TO aipc_node;

-- Link replacement table used by persist_claim.
GRANT SELECT, INSERT, DELETE ON TABLE
    aipc.claim_evidence_links
TO aipc_node;

-- Defense-in-depth: ensure aipc_node never holds TRUNCATE on any table in schema aipc.
REVOKE TRUNCATE ON ALL TABLES IN SCHEMA aipc FROM aipc_node;
