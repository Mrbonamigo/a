# AIPC Deployment v2

AIPC has two runtime profiles for review.

## One-command local demo

```bash
npm run seed:demo
npm run docker:demo
```

Services:

- API on `http://localhost:4010`
- Command Center on `http://localhost:4020`
- Local state in `.aipc-demo-state`
- Local evidence/artifacts in `storage/demo-artifacts`

## Enterprise review profile

```bash
npm run docker:enterprise
```

Services:

- API
- Command Center
- Postgres
- MinIO-compatible object storage
- OpenTelemetry collector stub

This profile is designed for diligence-style review. It demonstrates explicit contracts for database, storage and telemetry, while buyer production IAM, KMS, SIEM binding and WORM retention remain integration responsibilities.

## Smoke test

```bash
npm run docker:smoke
```

The smoke report is written to:

```text
release/docker-smoke-report.json
```

## Health checks

| Surface | Check |
|---|---|
| API | `GET /health` |
| API readiness | `GET /readiness` |
| Web | `GET /` |
| Postgres | `pg_isready` |
| MinIO | `mc ready local` |

## Demo secrets

Demo compose files use obvious placeholder secrets. These are not production credentials and must be replaced by the buyer before any production or sensitive review environment.
