# AIPC Incident Reconstruction

Incident reconstruction organizes AIPC decision traces, ledger-ready events, policy state and evidence references into a reviewer-readable timeline.

It is a forensic evidence organization layer, not a legal conclusion engine.

## Command

```bash
npm run observability:demo
```

Open:

- `release/demo-artifacts/observability/incident-reconstruction-report.md`
- `release/demo-artifacts/observability/incident-reconstruction-report.json`

## Reconstruction contents

- active policy identity and policy hash
- runtime decision timeline
- final effect per decision
- approval status
- winning rule names
- ledger evidence hashes
- root-cause hints
- limitations and reviewer path

## Privacy posture

The report uses `forensic-redacted` mode by default. It avoids raw prompts and raw runtime payloads while preserving enough evidence metadata for security, technical and buyer diligence.
