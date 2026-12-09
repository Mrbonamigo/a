# AIPC — Agent Governance Control Plane

AIPC is an **Agent Governance as Code** control plane. It declares, simulates, applies, enforces, audits and proves how AI agents can act in production.

It combines AIPL policy language, compiler artifacts, plan/apply/rollback/drift, runtime PDP, MCP Gateway governance, compliance library, policy tests, attack simulation, ledger proof, evidence room, Command Center UI contracts, guided onboarding, policy packs and enterprise hardening.

## Quick start

```bash
npm ci
npm run check
npm test
npm run demo:all
```

## Core demo

```bash
node dist/apps/cli/src/index.js compile examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/compile --stage production
node dist/apps/cli/src/index.js plan examples/agentic/mcp-tool-governance-v1.aipl --state ./.artifacts/demo/state --out-dir ./.artifacts/demo/plan --stage production
node dist/apps/cli/src/index.js command-center examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/command-center --stage production
node dist/apps/cli/src/index.js evidence-room examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/evidence-room --stage production
node dist/apps/cli/src/index.js enterprise-deployment examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/enterprise-deployment --stage production
node dist/apps/cli/src/index.js final-gate examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/final-gate --stage production
```

## Architecture

1. AIPL v1 agent-native language
2. Compiler 2.0 and graph IR
3. Plan/apply/rollback/drift state engine
4. Runtime enforcement fabric and MCP Gateway
5. Compliance library and policy test harness
6. Attack simulation and Ledger v2
7. Evidence Room and Premium Command Center
8. Guided onboarding and policy-pack ecosystem
9. Enterprise deployment/security hardening
10. Buyer Room and final release gate

## Buyer-room artifacts

- `docs/BROKER-BUYER-ROOM.md`
- `docs/buyer-room/01-executive-buyer-summary.md`
- `docs/buyer-room/02-architecture-dossier.md`
- `docs/buyer-room/03-demo-script.md`
- `docs/buyer-room/04-evidence-packet-sample.md`
- `docs/buyer-room/05-technical-validation.md`
- `docs/buyer-room/06-compliance-mapping-notes.md`
- `docs/buyer-room/07-security-notes.md`
- `docs/buyer-room/08-ip-commercial-memo.md`
- `docs/limitations.md`
- `release/checksums.json`

## Current final-gate status

Status: **release-ready**
Score: **100/100**

## Honest limitations

- AIPC produces technical governance evidence and mappings; it is not legal advice or a guaranteed certification engine.
- Attack simulation proves defined scenarios, not universal invulnerability.
- Local ledger proof is verifiable and tamper-evident, but independent notarization/KMS/object-lock binding is deployment-specific.
- The premium UI in this package is generated preview plus contracts; production multi-user UI hosting depends on PACK-18 deployment configuration.
- External identity, SIEM, object storage and KMS integrations are contract-ready but must be bound to the buyer environment.

## PACK-26/27 hardening update

AIPC now includes a standard-grade AIPL language ecosystem and multi-target compiler export layer:

- AIPL v1.0 spec, EBNF grammar, AST schema, security semantics, style guide and compatibility policy.
- AIPL linter, formatter, language-service report and VS Code syntax package.
- Cookbook examples for finance, healthcare admin, support PII, browser SaaS, MCP governance and code-agent production access.
- Compiler exports for AIPC runtime JSON, OPA/Rego, Cedar review format, MCP policy, Kubernetes admission and Microsoft AGT-style neutral review format.

Guardrail: third-party export formats are marked as compatibility/review artifacts unless formal validation exists.


## PACK-30/31 hardening update

AIPC now includes observability, SIEM-ready forensic traces and a premium persona demo trilogy:

- Canonical AIPC trace chain with request id, trace id, policy hash, policy version, decision id and evidence hashes.
- SIEM exports for generic JSONL, Splunk-style, Sentinel-style and Datadog-style formats.
- Forensic-redacted incident reconstruction with timeline, policy state, decision outcomes, ledger evidence and reviewer path.
- Premium demo trilogy for CISO, Platform Engineering and Legal/Buyer personas with 3-minute, 10-minute and deep-dive variants.
- Claim guardrails that prevent certification, legal conclusion or official third-party compatibility overclaims.

Useful commands:

```bash
npm run observability:demo
npm run demo:trilogy
npm run test:observability
npm run test:demo-trilogy
```

Current test corpus: **129/129 passing** via `npm test` in the PACK-30/31 build environment.
