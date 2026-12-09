# AIPC Operational Control-Plane API

## What changed in PACK-21

PACK-21 adds a real API surface that web review, demos and technical diligence can call without directly reading files.

Implemented core:

- `apps/api/src/control-plane-api.ts` exposes a testable operational API handler.
- `apps/api/src/server.ts` starts a dependency-light Node HTTP API.
- Middleware exists for demo auth/session role resolution, RBAC and in-memory rate limiting.
- Route group files exist for policies, plan, apply, drift, rollback, decisions, MCP, evidence, ledger and tests.
- OpenAPI-like document is available through `/openapi/aipc-control-plane-api.json`.

## Run

```bash
npm run dev:api
```

Default health endpoint:

```text
http://127.0.0.1:4020/health
```

## Smoke test

```bash
npm run api:smoke
```

## Key endpoints

| Endpoint | Purpose |
|---|---|
| `GET /health` | Health probe |
| `GET /version` | Product/API/policy version |
| `GET /readiness` | Demo-operational readiness status |
| `GET /v1/command-center` | API-backed Command Center model |
| `GET /v1/policies` | Policy summary list |
| `POST /v1/policies/:name/validate` | AIPL validation |
| `POST /v1/policies/:name/compile` | Compile source to manifest/graph/compliance/UI metadata |
| `POST /v1/policies/:name/plan` | Read-only plan review |
| `POST /v1/decide` | Runtime PDP decision |
| `GET /v1/mcp/tools` | MCP tool catalog |
| `POST /v1/mcp/tool-call` | Governed MCP tool-call decision |
| `POST /v1/evidence/bundles` | Evidence-room bundle generation |

## RBAC behavior

All endpoints except `GET /health` require either a signed HMAC-SHA256 `Authorization: Bearer <token>` session (`sub`, `role`, `exp`) verified with `sessionSecret`, or an `x-api-key` mapped server-side to a role (`buyer_viewer`, `auditor`, `ciso`, `legal_compliance`, `platform_engineer`, `admin`).

Self-asserted role headers are ignored, and unauthenticated requests return `401 Unauthorized` before RBAC evaluation.

Buyer Viewer cannot mutate state, apply plans, rollback, promote, see raw prompts, see raw secrets or access unredacted sensitive payloads.

## Honest boundary

This is an enterprise-demo-ready operational control-plane API. External identity, KMS, WORM storage, durable Postgres state and SIEM production bindings remain explicit buyer/environment integration responsibilities unless configured later.
