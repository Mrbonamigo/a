# AIPC Buyer Review Guide

Generated: 2026-05-31T00:00:00.000Z
Policy context: mcp_tool_governance
Audience: M&A reviewer, strategic buyer, technical diligence lead or executive sponsor.
Purpose: Provide 3-minute scan, 60-minute review and deep-dive paths that map product evidence to buyer questions.

## 3-minute scan path

Audience: Executive reviewer

Open Command Center, Evidence Room and buyer summary packet. Confirm category, product surface, demo artifacts and limitation note.

Paths:
- `release/buyer-room/manual-suite-index.md`
- `release/demo-artifacts/demo-trilogy/`

## 60-minute review path

Audience: Buyer diligence reviewer

Run guided onboarding, review AIPL spec, API docs, security posture, test summary, demo trilogy, private competitive matrix and release verification.

Commands:
- `npm run onboarding:build`
- `npm run release:verify`

Paths:
- `docs/language/AIPL-SPEC-v1.0.md`
- `docs/security/threat-model-v2.md`
- `release/test-results/test-summary.json`

## Technical deep dive path

Audience: Technical diligence reviewer

Inspect source packages, compiler targets, runtime E2E, MCP Gateway, SIEM export, incident reconstruction and release package checksums.

Commands:
- `npm run export:targets`
- `npm run demo:runtime-e2e`
- `npm run observability:demo`
- `npm run release:package`

## Caveats
- Private competitive and valuation materials are data-room-only artifacts.
- Buyer-specific value cases should be reviewed with appropriate commercial/legal advisors.
