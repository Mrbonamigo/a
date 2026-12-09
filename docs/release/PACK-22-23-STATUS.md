# PACK-22/23 Status

## PACK-22 — State Backend, Postgres and Artifact Storage

Implemented:

- Canonical state entities and schema contracts.
- SQLite local/offline profile with deterministic JSON state snapshot.
- Postgres enterprise-review profile and migration SQL.
- Local artifact store with checksums, redaction profile metadata and manifest verification.
- Seed demo command that creates policies, plans, evidence bundles, state profile and artifact manifest.
- Backup payload boundary that excludes buyer-managed secrets/KMS keys.

Primary outputs:

- `packages/state-backend/src/sqlite.ts`
- `packages/state-backend/src/postgres.ts`
- `packages/state-backend/src/artifact-store.ts`
- `packages/state-backend/src/object-storage-contract.ts`
- `apps/api/src/db/schema.sql`
- `apps/api/src/db/migrations/001_state_backend_core.sql`
- `apps/api/src/db/seed-demo.ts`
- `docs/state-backend.md`

## PACK-23 — Docker Demo and Enterprise Runtime Profiles

Implemented:

- API Dockerfile.
- Command Center Dockerfile.
- Demo compose profile.
- Enterprise review compose profile with Postgres, MinIO and OTel collector stub.
- API/web healthcheck scripts.
- Docker smoke report script.
- Deployment v2 guide and Docker README.

Primary outputs:

- `docker/Dockerfile.api`
- `docker/Dockerfile.web`
- `docker/compose.demo.yml`
- `docker/compose.enterprise.yml`
- `docker/healthcheck-api.sh`
- `docker/healthcheck-web.sh`
- `scripts/docker-smoke.mjs`
- `docs/deployment-v2.md`

## Validation

Expected commands:

```bash
npm test
npm run seed:demo
npm run docker:smoke
```
