# AIPC Premium Demo Trilogy

Policy: mcp_tool_governance@1.0.0

Package hash: sha256:815abbc260ab79a616322e3cc2266147e56b26606c00d6a798fcfe2dd98c3eb7

## Shared setup

- `npm run seed:demo`
- `npm run dev:api`
- `npm run command-center:web`
- `npm run mcp-gateway:demo`
- `npm run observability:demo`

## Claim guardrails

- Do not claim penetration testing, certification, regulatory approval, or official Microsoft/AgentID compatibility.
- Describe runtime, MCP, K8s, SIEM, and identity surfaces as demo-ready or integration-ready unless separately validated in a buyer environment.
- Do not expose unrelated portfolio materials.
- Use evidence, test reports, screenshots, and checksums instead of founder narration.

## CISO demo — unsafe MCP tool-call governed and evidenced

Buyer lens: Does AIPC prevent high-risk agent actions and produce security-review evidence instead of only dashboard visibility?

Proof artifacts:

- release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json
- release/security/security-posture-summary.md
- release/demo-artifacts/observability/siem-generic-jsonl.jsonl
- release/demo-artifacts/observability/incident-reconstruction-report.md

### 3-minute

Objective: Show the single highest-signal proof path with no source-code dependency.

Command: `npm run mcp-gateway:demo`

1. **Open MCP Tools** — Risk classes and trust state are visible from actual gateway events.
   - Open: `/mcp-tools`
   - Screenshot: `ciso-mcp-tools.png`
   - Buyer question answered: Can the buyer see governed tool-call behavior?
2. **Run unsafe tool-call** — Code execution and PII export scenarios are denied or approval-gated.
   - Open: `release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json`
   - Screenshot: `ciso-denied-tool-call.png`
   - Buyer question answered: Does the product fail safely on high-risk tools?
3. **Open security posture** — Fail-closed, RBAC, redaction, secret scan and evidence controls are summarized.
   - Open: `release/security/security-posture-summary.md`
   - Screenshot: `ciso-security-posture.png`
   - Buyer question answered: Can CISO diligence inspect controls quickly?

**What to say**

- AIPC defines governance intent, evaluates action risk, enforces decisions and emits proof-grade artifacts.
- This demo uses seeded evidence and reproducible commands so reviewers can rerun it without founder narration.

**What not to claim**

- Do not claim certification, legal conclusion, production penetration testing, or regulatory approval.
- Do not claim official third-party compatibility unless separately verified.
- Do not imply buyer environment integrations are already deployed when they are adapter-ready or demo-ready.

**Reset**

- npm run seed:demo
- npm run docker:reset

### 10-minute

Objective: Show complete persona journey from policy/evidence to decision output and export packet.

Command: `npm run demo:trilogy`

1. **Open MCP Tools** — Risk classes and trust state are visible from actual gateway events.
   - Open: `/mcp-tools`
   - Screenshot: `ciso-mcp-tools.png`
   - Buyer question answered: Can the buyer see governed tool-call behavior?
2. **Run unsafe tool-call** — Code execution and PII export scenarios are denied or approval-gated.
   - Open: `release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json`
   - Screenshot: `ciso-denied-tool-call.png`
   - Buyer question answered: Does the product fail safely on high-risk tools?
3. **Open security posture** — Fail-closed, RBAC, redaction, secret scan and evidence controls are summarized.
   - Open: `release/security/security-posture-summary.md`
   - Screenshot: `ciso-security-posture.png`
   - Buyer question answered: Can CISO diligence inspect controls quickly?
4. **Export SIEM evidence** — SOC-ready events preserve trace id, policy hash and final effect without raw payloads.
   - Open: `release/demo-artifacts/observability/siem-generic-jsonl.jsonl`
   - Screenshot: `ciso-siem-export.png`
   - Buyer question answered: Can security teams ingest the evidence later?

**What to say**

- The same policy identity appears across UI, API, runtime decision, trace, ledger and export artifacts.
- Where integration is buyer-specific, the demo labels it as an adapter/contract rather than pretending production binding is already complete.

**What not to claim**

- Do not claim certification, legal conclusion, production penetration testing, or regulatory approval.
- Do not claim official third-party compatibility unless separately verified.
- Do not imply buyer environment integrations are already deployed when they are adapter-ready or demo-ready.

**Reset**

- npm run seed:demo
- npm run demo:runtime-e2e
- npm run observability:demo

### deep-dive

Objective: Let technical, security and buyer reviewers inspect source, generated artifacts, tests and limitations.

Command: `npm test && npm run release:test-report && npm run demo:trilogy`

1. **Open MCP Tools** — Risk classes and trust state are visible from actual gateway events.
   - Open: `/mcp-tools`
   - Screenshot: `ciso-mcp-tools.png`
   - Buyer question answered: Can the buyer see governed tool-call behavior?
2. **Run unsafe tool-call** — Code execution and PII export scenarios are denied or approval-gated.
   - Open: `release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json`
   - Screenshot: `ciso-denied-tool-call.png`
   - Buyer question answered: Does the product fail safely on high-risk tools?
3. **Open security posture** — Fail-closed, RBAC, redaction, secret scan and evidence controls are summarized.
   - Open: `release/security/security-posture-summary.md`
   - Screenshot: `ciso-security-posture.png`
   - Buyer question answered: Can CISO diligence inspect controls quickly?
4. **Export SIEM evidence** — SOC-ready events preserve trace id, policy hash and final effect without raw payloads.
   - Open: `release/demo-artifacts/observability/siem-generic-jsonl.jsonl`
   - Screenshot: `ciso-siem-export.png`
   - Buyer question answered: Can security teams ingest the evidence later?
5. **Open test matrix** — Reviewer can map product claims to tests and generated artifacts.
   - Open: `release/test-results/test-matrix.md`
   - Screenshot: `ciso-test-matrix.png`
   - Buyer question answered: Are buyer-facing claims backed by deterministic validation?

**What to say**

- This path is for diligence, not stage theater: tests, docs, exports and generated artifacts should line up.
- AIPC is standard-capable, but the demo does not depend on market standardization to be valuable.

**What not to claim**

- Do not claim certification, legal conclusion, production penetration testing, or regulatory approval.
- Do not claim official third-party compatibility unless separately verified.
- Do not imply buyer environment integrations are already deployed when they are adapter-ready or demo-ready.

**Reset**

- npm run docker:reset
- npm run seed:demo
- npm run demo:trilogy
