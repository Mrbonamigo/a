# AIPC Release Package Plan

Generated: 2026-05-31T01:01:49.170Z
Release root: `release/package-staging`

## Readiness

- Blockers: 0
- Warnings: 0

## Required files

| Path | Status | Purpose |
|---|---|---|
| docs/private-competitive/overview.md | present | Private category matrix and handling rules. |
| docs/private-competitive/runtime-governance.md | present | Runtime governance battlecard. |
| docs/private-competitive/mcp-gateways.md | present | MCP gateway battlecard. |
| docs/private-competitive/identity-layers.md | present | Agent identity battlecard. |
| docs/private-competitive/grc-ai-governance.md | present | GRC / AI governance battlecard. |
| docs/private-competitive/opa-rego-cedar.md | present | Policy engine battlecard. |
| docs/private-competitive/buyer-specific-microsoft.md | present | Microsoft archetype value case. |
| docs/private-competitive/buyer-specific-kyndryl.md | present | Kyndryl / services archetype value case. |
| docs/private-competitive/buyer-specific-security-platform.md | present | Security platform archetype value case. |
| docs/private-competitive/standard-option-memo.md | present | Standard-option category acceleration memo. |
| scripts/release-clean.mjs | present | Release cleanup command. |
| scripts/release-package.mjs | present | Release package command. |
| scripts/release-verify.mjs | present | Release verification command. |
| release/test-results/test-summary.json | present | Buyer technical confidence. |
| release/security/security-posture-summary.md | present | CISO/security review. |
| release/demo-artifacts/demo-trilogy/demo-trilogy-package.json | present | Founder-independent demo package. |
| docs/manuals/AIPC-Technical-Manual.md | present | Technical reviewer manual. |
| docs/manuals/AIPC-Layperson-Manual.md | present | Non-technical buyer reviewer manual. |
| docs/onboarding-product-guide.md | present | Guided onboarding product guide. |
| docs/valuation/AIPC-Valuation-Dossier.md | present | Private valuation and standard-option thesis. |
| docs/valuation/standard-option-thesis.md | present | Controlled standard-option memo. |
| docs/valuation/buyer-specific-value-cases.md | present | Buyer-specific value cases. |
| release/buyer-room/valuation-dossier-index.md | present | Buyer-room valuation index. |
| release/final-gate-v2-report.json | present | Final hard polish gate output. |
| release/final-readme.md | present | Final release README. |
| release/final-limitations.md | present | Final known limitations. |
| release/final-demo-checklist.md | present | Final demo checklist. |

## Package sections

| Section | Source | Destination | Status |
|---|---|---|---|
| Source packages | packages | source/packages | included |
| Applications | apps | source/apps | included |
| Scripts | scripts | source/scripts | included |
| Examples | examples | source/examples | included |
| Documentation | docs | docs | included |
| OpenAPI | openapi | docs/openapi | included |
| Buyer room | release/buyer-room | buyer-room | included |
| Demo artifacts | release/demo-artifacts | demo-artifacts | included |
| Security | release/security | security | included |
| Test results | release/test-results | test-results | included |
| Screenshots | release/screenshots | screenshots | included |

## Blockers
- None.

## Warnings
- None.
