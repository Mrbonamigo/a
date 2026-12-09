# AIPC Final Gate v2 Report

Status: **release-ready**
Generated: 2026-05-31T00:00:00.000Z
Release: AIPC hardening v1.1 final freeze

## Readiness

- Blockers: 0
- Warnings: 0
- Weighted score: 96/100
- Security score: 96
- Tests: 145

## Scorecard

| Dimension | Score |
|---|---:|
| UI operational status | 67 |
| API status | 100 |
| Docker status | 100 |
| Security score | 96 |
| Language ecosystem | 100 |
| Export targets | 100 |
| MCP gateway | 100 |
| Docs completeness | 100 |
| Release hygiene | 100 |

## Checks

| Check | Status | Evidence | Detail |
|---|---|---|---|
| Command Center web app artifact | pass | apps/web/src/app/web-app.ts | apps/web/src/app/web-app.ts is present. |
| Operational control-plane API | pass | apps/api/src/control-plane-api.ts | apps/api/src/control-plane-api.ts is present. |
| State backend package | pass | packages/state-backend/src/index.ts | packages/state-backend/src/index.ts is present. |
| Docker enterprise profile | pass | docker/compose.enterprise.yml | docker/compose.enterprise.yml is present. |
| Security report v2 | pass | docs/security/security-hardening-report-v2.json | docs/security/security-hardening-report-v2.json is present. |
| Enterprise test summary | pass | release/test-results/test-summary.json | release/test-results/test-summary.json is present. |
| AIPL v1.0 spec | pass | docs/language/AIPL-SPEC-v1.0.md | docs/language/AIPL-SPEC-v1.0.md is present. |
| Compiler target exports | pass | release/exports/sample-targets | release/exports/sample-targets is present. |
| Executable MCP gateway | pass | apps/mcp-gateway/src/server.ts | apps/mcp-gateway/src/server.ts is present. |
| Runtime E2E demo | pass | release/demo-artifacts/runtime-e2e/runtime-e2e-report.json | release/demo-artifacts/runtime-e2e/runtime-e2e-report.json is present. |
| Observability demo artifacts | pass | release/demo-artifacts/observability/trace-chain.json | release/demo-artifacts/observability/trace-chain.json is present. |
| Demo trilogy package | pass | release/demo-artifacts/demo-trilogy/demo-trilogy-package.json | release/demo-artifacts/demo-trilogy/demo-trilogy-package.json is present. |
| Private competitive matrix | pass | docs/private-competitive/overview.md | docs/private-competitive/overview.md is present. |
| Release packaging scripts | pass | scripts/release-package.mjs | scripts/release-package.mjs is present. |
| Guided onboarding product | pass | docs/onboarding-product-guide.md | docs/onboarding-product-guide.md is present. |
| Technical and layperson manuals | pass | docs/manuals/AIPC-Technical-Manual.md | docs/manuals/AIPC-Technical-Manual.md is present. |
| Valuation and standard-option dossier | pass | docs/valuation/AIPC-Valuation-Dossier.md | docs/valuation/AIPC-Valuation-Dossier.md is present. |
| Final known limitations | pass | release/final-limitations.md | release/final-limitations.md is present. |
| Release verification | pass | release/final-verification-report.json | Release verification status: passed, blockers=0, warnings=0. |
| Security score 90+ | pass | docs/security/security-hardening-report-v2.json | Security score: 96. |
| Test corpus 100+ | pass | release/test-results/test-summary.json | Test count: 145. |
| Valuation caveats present | pass | docs/valuation/AIPC-Valuation-Dossier.md | Dossier includes non-advice and non-guarantee caveats. |

## Accepted-risk rationale

- External identity, KMS, WORM storage and SIEM binding remain buyer-environment integrations with explicit adapter contracts.
- Security posture is enterprise-demo-ready/diligence-ready; no independent penetration test or regulatory certification is claimed.
- Valuation dossier is a negotiation artifact, not financial, legal, tax or M&A advice.
- Third-party export adapters are integration-ready formats unless official compatibility is independently validated.
