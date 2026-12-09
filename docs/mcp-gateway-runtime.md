# AIPC Executable MCP Gateway Runtime

This pack turns the MCP governance package into a small executable gateway surface. It is intentionally compact: the goal is to prove interception, policy evaluation, fail-closed behavior, ledger-ready events, and Command Center visibility without pretending to be a full MCP hosting platform.

## What exists

- `apps/mcp-gateway/src/server.ts` exposes a service and HTTP handler for `/health`, `/tools`, `/activity`, and `/tool-call`.
- `apps/mcp-gateway/src/tool-registry.ts` builds a governed tool registry with trust status, risk classification, schema hash, and drift state.
- `apps/mcp-gateway/src/policy-client.ts` provides local policy evaluation and fail-closed policy-client modes.
- `apps/mcp-gateway/src/demo-tools.ts` includes five deterministic demo scenarios: read-only allow, external send approval/deny, code execution deny, PII export deny, and untrusted server deny.
- `apps/mcp-gateway/src/ledger-events.ts` converts decisions into buyer-safe activity records.

## Run

```bash
npm run mcp-gateway:demo
```

Output goes to:

```txt
release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json
release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.md
```

## Review posture

The gateway is enterprise-demo-ready. It is not a claim of official MCP certification or production hardening. It proves the control path:

```txt
MCP tool call -> registry classification -> policy evaluation -> decision -> approval card -> ledger-ready event -> evidence hash
```

## Diligence guardrails

- Unknown MCP servers deny by default.
- Schema drift is surfaced through hash mismatch.
- Risky tool classes require approval or denial depending on policy.
- Raw prompts, tokens, and raw payloads are not required in buyer-safe activity summaries.
