# AIPC Guided Onboarding and Demo Scenarios

PACK-16 turns the Command Center and Evidence Room into a self-explaining product layer. The goal is not a decorative tour. The goal is to let a CISO, legal reviewer, platform engineer, product owner, or buyer understand what the policy proves, where to click, what to export, and what boundary still requires human/specialist review.

## CLI

```bash
aipc onboarding examples/agentic/mcp-tool-governance-v1.aipl --out-dir .artifacts/onboarding --stage production
aipc demo-scenarios examples/agentic/finance-agent-v1.aipl --out-dir .artifacts/demo-scenarios --stage production
```

## Personas

- CISO / Security: starts from Agent Graph, Blast Radius, MCP Tools and Test Lab.
- Legal / Compliance: starts from Compliance Matrix, Evidence Room and limitation notes.
- Platform Engineering: starts from Policy Studio, Decision Explorer, MCP Tools and runtime artifacts.
- Product AI Owner: starts from Plan Review, approval gates and rollout state.
- Buyer / Diligence: starts from Evidence Room and offline review exports.

## Required exports

- `guided-onboarding-model.json`
- `persona-routes.json`
- `first-run-checklist.json`
- `guided-tours.json`
- `demo-scenarios.json`
- `guided-onboarding-preview.html`
- per-persona tour JSON/Markdown
- per-scenario narrative JSON/Markdown

## Guardrails

Buyer mode hides raw prompt bodies, sensitive runtime payloads, private registry paths, full ledger event payloads and internal security notes. It keeps value visible while keeping sensitive internals out of the public/buyer-facing lane.
