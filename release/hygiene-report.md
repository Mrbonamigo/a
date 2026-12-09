# AIPC Repository Hygiene Report

Generated: 2026-05-31T01:01:49.174Z

## Summary

- Files scanned: 508
- LOC: 120587
- Large files: 1
- Duplicate hash groups: 17

## Required artifact status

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

## Large files

- release/AIPC_RELEASE_PACKAGE.zip (582329 bytes)

## Duplicate candidates

- cc80abd862decf46776acd29fe3499e4dd00555fa3615953352927d8e1034976: apps/web/src/app/agent-graph/index.ts, apps/web/src/app/blast-radius/index.ts, apps/web/src/app/command-center/index.ts, apps/web/src/app/compliance-matrix/index.ts, apps/web/src/app/decision-explorer/index.ts, apps/web/src/app/evidence-room/index.ts, apps/web/src/app/mcp-tools/index.ts, apps/web/src/app/plan-review/index.ts, apps/web/src/app/policy-studio/index.ts, apps/web/src/app/registry/index.ts, apps/web/src/app/test-lab/index.ts
- b5cd8cc550ba5023a6da04dc2a3652232769bfc3fb14d2eb20d3347a7649c478: .aipc-demo-state/policies/browser_saas_agent_governance/1_0_0/manifest.json, storage/demo-artifacts/policies/browser_saas_agent_governance/1.0.0/manifest.json
- 2bffedd2343b32b9d4730c29ec0d0ac62824fe3150654237910ebe1089265474: .aipc-demo-state/policies/browser_saas_agent_governance/1_0_0/plan.json, storage/demo-artifacts/plans/plan_browser_saas_agent_governance_new_to_1_0_0_6509bba382c7.json
- 818e25ba4164409bb1658f83409bac97796edda6c52f253eae375efc70489769: .aipc-demo-state/policies/enterprise_agent_governance/1_0_0/manifest.json, storage/demo-artifacts/policies/enterprise_agent_governance/1.0.0/manifest.json
- 0899e546c84e40052b1a3a553e544dae82df4f7d37c65babe28b86bbbdf84fc9: .aipc-demo-state/policies/enterprise_agent_governance/1_0_0/plan.json, storage/demo-artifacts/plans/plan_enterprise_agent_governance_new_to_1_0_0_2116531882a9.json
- 4114d02c701a9c0a433af9f1e6f6a586dea40bf0ae384b7bb0bf5e7126bee09e: .aipc-demo-state/policies/external_email_agent_governance/1_0_0/manifest.json, storage/demo-artifacts/policies/external_email_agent_governance/1.0.0/manifest.json
- 336224ddf679b89092e0ef3cef9f9a787ab511477dad531fc61e07d4eb17112f: .aipc-demo-state/policies/external_email_agent_governance/1_0_0/plan.json, storage/demo-artifacts/plans/plan_external_email_agent_governance_new_to_1_0_0_ba305e5c7e6d.json
- 25baefa4d127c249b271f221c0d94e6369456507b9bd5eb3f02a1f9d0ace5b42: .aipc-demo-state/policies/mcp_tool_governance/1_0_0/manifest.json, storage/demo-artifacts/policies/mcp_tool_governance/1.0.0/manifest.json
- c2a9fa19115e6a2e62820bf82be02d8b6b390965f4f4cef22943a4f409df83b2: .aipc-demo-state/policies/mcp_tool_governance/1_0_0/plan.json, storage/demo-artifacts/plans/plan_mcp_tool_governance_new_to_1_0_0_78328c5a888c.json
- 10307ad0afa3e3f95a51de7e05339ec06574e16ade99320937cf89e9881ce5da: docs/buyer-room/08-ip-commercial-memo.md, docs/valuation-differentiation.md
- 4d0fd4a9d4e676347c7fa635314c8b3d370abe70d75b6301b0f9a6e174e35316: docs/demo-trilogy.md, release/demo-artifacts/demo-trilogy/demo-trilogy.md
- 3a411000eed2da54fdcddbe771f0f0da3ebc30074625f2d43eede59882150c31: docs/onboarding-product-guide.md, release/onboarding/guided-onboarding-product-guide.md
- 62044b3fad94242d2ed964766ea7bf7edf32326300e8b62865500985407b855f: docs/private-competitive/overview.md, release/buyer-room/private-competitive-overview.md
- 94c40af37bdb87584075a9d6292b48b3d9ee575741c929cdfac5d94b8359edf5: docs/security/security-hardening-report-v2.json, release/security/security-hardening-report-v2.json
- bb97b6e7d403078773b2f1eecd8ac379d80415e7241690783ce571311008c095: examples/agentic/finance-agent-v1.aipl, examples/demo-scenarios/finance-agent-v1.aipl
- 7ab272bc1e1309d5937f33a88f238db6e30eaf75ac5f2e821f67607413144c28: examples/agentic/mcp-tool-governance-v1.aipl, examples/demo-scenarios/mcp-tool-governance-v1.aipl
- 1ce6f8249427fa7117504e7738df566e93e47100ca3f0cce64d54119ca56ae86: examples/agentic/support-pii-agent-v1.aipl, examples/demo-scenarios/support-pii-agent-v1.aipl

## Ignored paths

- .artifacts
- .git
- .registry
- .registry_governance_demo
- dist
- node_modules
- release/package-staging
- release/source

## Known limitations

- This hygiene report is deterministic repository review support, not a legal IP audit.
- Large generated artifacts may be acceptable when explicitly included in release outputs.
- Named buyer/competitor documents require manual factual review before external use.
