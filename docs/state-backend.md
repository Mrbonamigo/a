# AIPC State Backend

AIPC now has a durable-state contract for buyer review: policies, policy versions, plans, apply events, drift reports, runtime decisions, ledger checkpoints, evidence bundles, user roles, export jobs and integration targets.

## Profiles

| Profile | Purpose | Storage |
|---|---|---|
| SQLite local demo | Portable/offline review without native dependencies | SQL schema + deterministic JSON state snapshot |
| Postgres enterprise review | Diligence-style runtime with explicit DB schema | Postgres schema + Docker profile |
| Artifact store | Evidence, plans, manifests and backups | Local filesystem by default, S3/R2/MinIO-compatible contract |

## Commands

```bash
npm run seed:demo
npm run docker:smoke
```

Seed output:

- `.aipc-demo-state/state.json`
- `.aipc-demo-state/sqlite-profile.json`
- `.aipc-demo-state/sqlite-state-snapshot.json`
- `.aipc-demo-state/postgres-profile/postgres-profile.json`
- `storage/demo-artifacts/artifact-manifest.json`

## Canonical entities

- Policy
- PolicyVersion
- Plan
- ApplyEvent
- DriftReport
- RuntimeDecision
- LedgerCheckpoint
- EvidenceBundle
- UserRole
- ExportJob
- IntegrationTarget

## Backup/restore boundaries

Backup exports include deterministic state, artifact manifests and checksums. They intentionally do not include buyer-managed KMS keys, production identity-provider secrets or external WORM retention configuration.

## Redaction posture

Every buyer-facing evidence bundle should declare persona, redaction profile, checksum and missing-evidence count. Buyer exports must not include raw prompts, tokens, secrets or unredacted payloads.
