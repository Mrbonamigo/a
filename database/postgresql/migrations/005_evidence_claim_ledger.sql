CREATE TABLE IF NOT EXISTS aipc.evidence_ledger (
    sequence bigint PRIMARY KEY CHECK (sequence > 0),
    evidence_id text NOT NULL UNIQUE,
    evidence_type text NOT NULL,
    subject_id text NOT NULL,
    producer_id text NOT NULL,
    producer_role text NOT NULL,
    payload_sha256 text NOT NULL,
    previous_entry_sha256 text,
    entry_sha256 text NOT NULL UNIQUE,
    observed_at timestamptz NOT NULL,
    envelope jsonb NOT NULL,
    appended_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE OR REPLACE FUNCTION aipc.verify_evidence_append()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    last_sequence bigint;
    last_hash text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('aipc.evidence_ledger.v2'));
    SELECT sequence, entry_sha256 INTO last_sequence, last_hash
      FROM aipc.evidence_ledger ORDER BY sequence DESC LIMIT 1;
    IF NEW.sequence <> coalesce(last_sequence, 0) + 1 THEN
        RAISE EXCEPTION 'AIPC-EVIDENCE-SEQUENCE expected %, received %', coalesce(last_sequence, 0) + 1, NEW.sequence;
    END IF;
    IF NEW.previous_entry_sha256 IS DISTINCT FROM last_hash THEN
        RAISE EXCEPTION 'AIPC-EVIDENCE-CHAIN previous hash mismatch';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS evidence_append_guard ON aipc.evidence_ledger;
CREATE TRIGGER evidence_append_guard BEFORE INSERT ON aipc.evidence_ledger
FOR EACH ROW EXECUTE FUNCTION aipc.verify_evidence_append();

CREATE OR REPLACE FUNCTION aipc.reject_append_only_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'AIPC-EVIDENCE-APPEND-ONLY mutation rejected';
END $$;

DROP TRIGGER IF EXISTS evidence_update_guard ON aipc.evidence_ledger;
CREATE TRIGGER evidence_update_guard BEFORE UPDATE OR DELETE ON aipc.evidence_ledger
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

CREATE TABLE IF NOT EXISTS aipc.evidence_attestations (
    attestation_id text PRIMARY KEY,
    evidence_id text NOT NULL REFERENCES aipc.evidence_ledger(evidence_id),
    verifier_id text NOT NULL,
    verifier_type text NOT NULL,
    evidence_payload_sha256 text NOT NULL,
    expires_at timestamptz NOT NULL,
    attestation jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.claim_ledger (
    claim_id text PRIMARY KEY,
    subject_id text NOT NULL,
    criticality text NOT NULL CHECK (criticality IN ('standard', 'critical')),
    state text NOT NULL CHECK (state IN ('unproven', 'verified', 'stale', 'invalidated', 'limited')),
    claim jsonb NOT NULL,
    evaluated_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.claim_evidence_links (
    claim_id text NOT NULL REFERENCES aipc.claim_ledger(claim_id),
    evidence_id text NOT NULL REFERENCES aipc.evidence_ledger(evidence_id),
    PRIMARY KEY (claim_id, evidence_id)
);

CREATE TABLE IF NOT EXISTS aipc.evidence_incident_links (
    evidence_id text NOT NULL REFERENCES aipc.evidence_ledger(evidence_id),
    incident_id text NOT NULL,
    PRIMARY KEY (evidence_id, incident_id)
);

CREATE TABLE IF NOT EXISTS aipc.proof_bundles (
    bundle_id text PRIMARY KEY,
    claim_id text NOT NULL REFERENCES aipc.claim_ledger(claim_id),
    ledger_head_sha256 text NOT NULL,
    bundle jsonb NOT NULL,
    verification jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS aipc.legacy_ledger_migration (
    source_path text PRIMARY KEY,
    source_sha256 text NOT NULL,
    destination_type text NOT NULL,
    destination_id text,
    disposition text NOT NULL CHECK (disposition IN ('migrated', 'compatibility', 'quarantine')),
    limitation text
);

CREATE INDEX IF NOT EXISTS evidence_subject_type_time_idx ON aipc.evidence_ledger(subject_id, evidence_type, observed_at DESC);
CREATE INDEX IF NOT EXISTS attestations_evidence_verifier_idx ON aipc.evidence_attestations(evidence_id, verifier_type, expires_at DESC);
CREATE INDEX IF NOT EXISTS claims_subject_state_idx ON aipc.claim_ledger(subject_id, state);
