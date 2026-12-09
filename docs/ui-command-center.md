# Premium UI Command Center

PACK-15 defines the Command Center surface as buyer-facing diligence infrastructure.

The goal is not a generic dashboard. Each screen must answer five questions:

1. What does this prove?
2. Why does it matter?
3. How should the reviewer interpret it?
4. Which risk or diligence question does it reduce?
5. Which export should be generated next?

## Command

```bash
aipc command-center examples/agentic/mcp-tool-governance-v1.aipl \
  --out-dir .artifacts/command-center \
  --stage production
```

## Outputs

- `command-center-model.json`: complete UI contract.
- `screen-contracts.json`: screen-by-screen buyer-grade contract.
- `api-route-catalog.json`: API routes mapped to screens.
- `demo-seed-data.json`: five buyer-ready scenarios.
- `premium-command-center-preview.html`: self-contained static preview.
- `ui-command-center-summary.md`: human summary.
- `evidence-room/`: nested evidence-room bundle when the command is used.

## Screens

- Command Center
- Policy Studio
- Agent Graph
- Plan Review
- Blast Radius
- Compliance Matrix
- Decision Explorer
- Incident Reconstruction
- Evidence Room
- Registry
- Test Lab
- MCP Tools

## Demo scenarios

- External Email Agent Governance
- Finance Approval Agent
- Support PII Agent
- MCP Tool Call Governance
- Browser/SaaS Agent Diligence

## Implementation note

This pack keeps the UI dependency-light and generates a static premium HTML preview plus reusable TypeScript contracts. The enterprise deployment pack can mount these contracts into a richer app shell without changing the buyer-facing semantics.
