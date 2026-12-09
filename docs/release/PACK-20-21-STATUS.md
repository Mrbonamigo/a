# PACK-20/21 Status

## PACK-20 — Real Command Center Web App

Status: implemented and tested.

Highlights:

- Added navigable static Command Center app generated from real Command Center model data.
- Added persona modes: CISO, Platform Engineering, Legal/Compliance, Buyer Viewer and Internal Reviewer.
- Bound every screen to a route, API endpoint, buyer-safety flag, empty state and safe demo actions.
- CLI `command-center` now generates `command-center-app.html`, `command-center-web-app.json` and `command-center-web-app.md`.

## PACK-21 — Operational Control-Plane API

Status: implemented and tested.

Highlights:

- Added testable API handler and runnable Node HTTP server.
- Added health, version, readiness, command-center, policy, plan, graph, compliance, decision, MCP and evidence routes.
- Added auth/session role resolution, RBAC and in-memory rate-limit middleware.
- Added route group contracts for the full control-plane API surface.
- Added `npm run dev:api`, `npm run api:smoke`, `npm run test:api` and `npm run test:ui-smoke` scripts.

## Validation

```bash
npm test
npm run command-center:web
npm run api:smoke
```

Latest local run passed: 40/40 tests.

## Remaining Sprint A work

PACK-22 remains the next major step: durable SQLite/Postgres state backend, artifact storage abstraction, deterministic demo seed and backup/restore roundtrip.
