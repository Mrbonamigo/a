CREATE TABLE IF NOT EXISTS aipc.governance_telemetry (
    event_id text PRIMARY KEY,
    source_id text NOT NULL,
    source_class text NOT NULL,
    signal_kind text NOT NULL,
    observed_at timestamptz NOT NULL,
    collected_at timestamptz NOT NULL,
    evidence_ids jsonb NOT NULL,
    integrity_verified boolean NOT NULL,
    event jsonb NOT NULL,
    ingested_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

DROP TRIGGER IF EXISTS governance_telemetry_update_guard ON aipc.governance_telemetry;
CREATE TRIGGER governance_telemetry_update_guard
BEFORE UPDATE OR DELETE ON aipc.governance_telemetry
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

CREATE TABLE IF NOT EXISTS aipc.measure_reports (
    report_id text PRIMARY KEY,
    request_id text NOT NULL,
    measure_id text NOT NULL,
    measure_version text NOT NULL,
    state text NOT NULL CHECK (state IN ('verified', 'degraded', 'violated', 'unknown', 'stale', 'not_applicable', 'unproven')),
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    coverage jsonb NOT NULL,
    evidence_ids jsonb NOT NULL,
    report jsonb NOT NULL,
    evaluated_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

DROP TRIGGER IF EXISTS measure_reports_update_guard ON aipc.measure_reports;
CREATE TRIGGER measure_reports_update_guard
BEFORE UPDATE OR DELETE ON aipc.measure_reports
FOR EACH ROW EXECUTE FUNCTION aipc.reject_append_only_mutation();

CREATE TABLE IF NOT EXISTS aipc.assurance_measure_bindings (
    assurance_id text PRIMARY KEY,
    binding jsonb NOT NULL,
    source_id text NOT NULL,
    source_start_offset bigint NOT NULL,
    source_end_offset bigint NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (source_start_offset >= 0 AND source_end_offset > source_start_offset)
);

CREATE INDEX IF NOT EXISTS governance_telemetry_kind_time_idx
ON aipc.governance_telemetry(signal_kind, observed_at DESC);
CREATE INDEX IF NOT EXISTS governance_telemetry_source_time_idx
ON aipc.governance_telemetry(source_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS measure_reports_measure_time_idx
ON aipc.measure_reports(measure_id, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS measure_reports_state_time_idx
ON aipc.measure_reports(state, evaluated_at DESC);
