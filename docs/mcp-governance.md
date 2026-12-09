# PACK-09 MCP Gateway Governance

PACK-09 makes MCP a first-class governance surface. The gateway stands between agents and tools, classifies tool risk, checks server trust, detects schema drift/injection, evaluates AIPC policy, and emits ledger-ready events.

## Tool risk classes

- `read-only`
- `write`
- `external-send`
- `code-exec`
- `data-export`
- `financial`
- `identity`
- `admin`
- `unknown`

Risky classes are approval-first by default: code execution, data export, external send, financial, identity, and admin.

## CLI governance check

```bash
aipc mcp-govern examples/agentic/mcp-tool-governance-v1.aipl \
  --input examples/mcp/read-only-tool-call.json \
  --out-dir .artifacts/mcp-governance \
  --stage production
```

For risky tools:

```bash
aipc mcp-govern examples/agentic/mcp-tool-governance-v1.aipl \
  --input examples/mcp/governed-tool-call.json \
  --out-dir .artifacts/mcp-code-exec \
  --stage production
```

## Ledger-ready events

The package emits structured events for:

- `tool_discovered`
- `tool_call_requested`
- `tool_call_allowed`
- `tool_call_denied`
- `tool_call_approved`

These are intentionally shaped for a later Ledger v2 integration without forcing PACK-09 to rewrite the existing accountability ledger.

## Security posture

Unknown MCP servers are denied unless allowlisted. MCP tool schemas and descriptions are treated as untrusted input, because schema text can itself become an attack surface for tool-description injection.
