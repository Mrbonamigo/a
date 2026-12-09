CREATE INDEX IF NOT EXISTS policies_created_at_idx ON aipc.policies(created_at DESC);
CREATE INDEX IF NOT EXISTS sessions_principal_expiry_idx ON aipc.sessions(principal_id, expires_at DESC);
CREATE INDEX IF NOT EXISTS jobs_status_created_idx ON aipc.jobs(status, created_at);
CREATE INDEX IF NOT EXISTS audit_events_subject_sequence_idx ON aipc.audit_events(subject_id, sequence);
