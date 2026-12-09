# AIPC Broker / Buyer Room

Readiness: **release-ready** (100/100)
Policy: **mcp_tool_governance@1.0.0**

## Executive summary
AIPC is positioned as a control plane for governed AI agents: policy language, plan/apply state engine, runtime decisions, MCP tool governance, evidence room and ledger proof. The reviewed demo policy is mcp_tool_governance@1.0.0, with evidence completeness around 89 for generated artifacts.

## Architecture dossier
- AIPL v1 expresses systems, agents, tools, data, approvals, evidence, incidents, deployments and regulatory profiles.
- Compiler emits manifest, graph, runtime config, Rego, compliance, UI metadata, schema and risk artifacts.
- Plan/apply/rollback/drift creates a Terraform-like governance ritual before production policy changes.
- PDP and MCP Gateway move enforcement before agent action and link decisions back to ledger evidence.
- Evidence Room and Command Center convert technical artifacts into buyer-reviewable packets.

## Demo paths
### 15min
- Open Command Center preview.
- Show Agent Graph and Blast Radius.
- Generate Evidence Room buyer packet.
- Open final limitations and checksum inventory.

### 30min
- Compile AIPL v1 policy.
- Run plan and discuss risk/compliance deltas.
- Govern one MCP tool call.
- Run policy tests and attack simulation.
- Export buyer/CISO packets.

### 60min
- Walk AIPL language and schema contracts.
- Review state engine and runtime fabric.
- Inspect ledger v2 proof and privacy views.
- Review enterprise deployment/security hardening.
- Close on buy-vs-build and integration path.

## Evidence list
- manifest.json, graph.json, runtime-config.json, policy.rego and compile report
- plan.json, plan summary, risk delta, compliance delta and blast-radius delta
- compliance library matrix and evidence completeness score
- policy test harness report and attack simulation report
- ledger v2 checkpoint, privacy views and verification report
- Evidence Room persona packets and offline review HTML
- Command Center screen contracts and preview HTML
- Enterprise deployment bundle, threat model, RBAC matrix and runbooks
- Final checksum inventory and release manifest

## Technical validation
- npm ci
- npm run check
- npm test
- npm run test:integration
- npm run demo:all
- node dist/apps/cli/src/index.js final-gate examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/final-gate --stage production

## Known limitations
- AIPC produces technical governance evidence and mappings; it is not legal advice or a guaranteed certification engine.
- Attack simulation proves defined scenarios, not universal invulnerability.
- Local ledger proof is verifiable and tamper-evident, but independent notarization/KMS/object-lock binding is deployment-specific.
- The premium UI in this package is generated preview plus contracts; production multi-user UI hosting depends on PACK-18 deployment configuration.
- External identity, SIEM, object storage and KMS integrations are contract-ready but must be bound to the buyer environment.

## Final checks
- PASS — Fresh install/build/test/demo commands are documented. (README.md and test-matrix.md)
- PASS — Evidence Room can generate buyer, CISO, legal, platform and regulator packets. (evidence-room-manifest.json)
- PASS — Premium Command Center has all critical screen contracts. (screen-contracts.json)
- PASS — Enterprise deployment/security hardening exists with config validation. (enterprise-deployment-bundle.json / security-hardening-report.json)
- PASS — Known limitations are explicit and buyer-safe. (docs/limitations.md)
- PASS — Checksum inventory exists for release reproducibility. (release/checksums.json)
- PASS — Evidence completeness is high enough for buyer preview. (Evidence score 89)
- PASS — Policy compiles without blocker diagnostics. (compile-report.json)
