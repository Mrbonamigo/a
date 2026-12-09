# AIPC Docker Runtime Profiles

## Demo profile

```bash
npm run seed:demo
npm run docker:demo
npm run docker:smoke
```

The demo profile runs API + Command Center with local state/artifact storage. It is intended for a clean 10-minute reviewer path.

## Enterprise review profile

```bash
npm run docker:enterprise
npm run docker:smoke
```

The enterprise profile adds Postgres, MinIO-compatible object storage and an OpenTelemetry collector stub. It is not a claim of buyer production deployment; it is a diligence-style profile showing explicit integration contracts.

## Health checks

- API: `GET /health`
- Web: `GET /`
- Postgres: `pg_isready`
- MinIO: `mc ready local`
