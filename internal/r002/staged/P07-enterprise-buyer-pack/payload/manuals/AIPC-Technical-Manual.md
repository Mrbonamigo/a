# AIPC Technical Manual

Generated: 2026-05-31T00:00:00.000Z
Policy context: mcp_tool_governance
Audience: Technical/product reviewers, platform engineering, security engineering and integration teams.
Purpose: Explain architecture, packages, data flow, CLI/API/web surfaces, compiler targets, security controls, tests, deployment and extension points.

## Architecture map

Audience: Technical reviewer

AIPC is organized as a policy lifecycle control plane: AIPL source enters parser/compiler packages, emits manifests and target exports, feeds plan/apply and runtime decision surfaces, records ledger/evidence artifacts and exposes buyer review through Command Center and Evidence Room.

Paths:
- `packages/compiler/src/index.ts`
- `packages/compiler-targets/src/index.ts`
- `apps/api/src/control-plane-api.ts`
- `apps/web/src/app/web-app.ts`

## Data flow

Audience: Platform/security reviewer

The canonical flow is source policy to validation diagnostics to compiled manifest to plan to runtime decision to ledger/evidence bundle. Every buyer-facing export should reference policy hash, persona, redaction profile and checksum where applicable.

Paths:
- `docs/api-control-plane.md`
- `docs/state-backend.md`
- `docs/observability.md`

## Core commands

Audience: Technical operator

These commands validate build, tests, API, web app, Docker smoke, demos, onboarding and release readiness.

Commands:
- `npm test`
- `npm run dev:api`
- `npm run dev:web`
- `npm run docker:smoke`
- `npm run demo:trilogy`
- `npm run onboarding:build`
- `npm run manuals:build`
- `npm run release:verify`

## Extension points

Audience: Buyer integration team

External identity, KMS, SIEM, object storage, WORM retention and enterprise deployment bindings are integration contracts/adapters rather than claims of pre-bound production operation inside the buyer environment.

Paths:
- `packages/security/src/oidc-adapter.ts`
- `packages/security/src/encryption.ts`
- `packages/siem-export/src/index.ts`
- `packages/state-backend/src/object-storage-contract.ts`

## Caveats
- This manual documents product architecture and demo/integration surfaces, not production certification.
- Buyer-specific identity, KMS, WORM storage, SIEM and deployment binding remain environment integration responsibilities.
