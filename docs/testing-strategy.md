# AIPC Testing Strategy

AIPC now ships an enterprise test corpus aimed at buyer diligence rather than inflated no-op checks. The test suite covers parser/compiler behavior, runtime decisions, MCP adversarial surfaces, API/RBAC, UI smoke, security controls, secret scanning, encryption, sessions, artifact integrity, executable MCP gateway, runtime E2E enforcement surfaces, observability/SIEM, incident reconstruction, premium demo trilogy, private competitive/release packaging, guided onboarding product, manual suite and golden regression examples.

# AIPC Enterprise Test Matrix

Total tests: **145**
Status: **passed-local**

| Suite | Tests | Purpose |
|---|---:|---|
| parser | 15 | Positive and negative AIPL parser/compiler corpus. |
| runtime | 12 | Runtime decision, fail-closed and PDP behavior. |
| mcp | 10 | Tool classification, trust, schema and gateway outcomes. |
| ledger-artifacts | 8 | Ledger, Merkle, artifact integrity and tamper checks. |
| api-rbac | 13 | API contracts, security headers, RBAC and buyer-safe routes. |
| ui-onboarding | 9 | Command Center and persona route smoke coverage. |
| security | 20 | Encryption, sessions, secret scanning, OIDC/KMS contracts and v2 security report. |
| language-ecosystem | 2 | AIPL spec, linter, formatter, symbols, VS Code syntax package, and cookbook compile corpus. |
| compiler-targets | 2 | Multi-target exports for runtime JSON, OPA/Rego, Cedar, MCP policy, K8s admission, and Microsoft-style neutral format. |
| mcp-gateway-runtime-e2e | 6 | Executable MCP gateway, fail-closed gateway behavior, Kubernetes admission, runtime E2E, and webhook adapter coverage. |
| observability-siem-incident | 3 | Trace propagation, SIEM exports, forensic-redacted incident reconstruction, and evidence linkage. |
| premium-demo-trilogy | 1 | CISO, platform engineering, and legal/buyer demo flows with duration variants and claim guardrails. |
| private-competitive-battlecards | 3 | Private category matrix, battlecards, buyer-specific value cases, standard-option memo, and no-public-leakage review. |
| release-packaging-source-hygiene | 3 | Repository hygiene, release package plan, required artifacts, checksums, transfer checklist, and release verification gates. |
| guided-onboarding-product | 2 | Role-specific onboarding product flows, buyer-safe actions, replay/reset state, HTML preview, and screen coverage. |
| manual-suite | 2 | Technical manual, layperson manual, operator quickstart, buyer review guide, limitations document, and buyer-room manual index. |
| valuation-standard-option-dossier | 3 | Valuation dossier, standard-option thesis, buyer-specific value cases, strategic discount policy, risk/haircut map, and private caveats. |
| final-hard-polish-gate | 3 | Final gate v2 scoring, release manifest, known limitations, final demo checklist, checksum inventory, and buyer-room freeze artifacts. |
| golden-existing | 28 | Prior pack regression corpus from PACK-00 through PACK-23. |

## Commands
- npm test
- npm run test:security
- npm run test:mcp
- npm run test:api
- npm run test:ui-smoke
- npm run test:golden
- npm run test:observability
- npm run test:demo-trilogy

