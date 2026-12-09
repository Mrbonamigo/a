# AIPL Specification v1.0

**AIPL** is the Agent Intent Policy Language used by AIPC to define, test, compile, simulate, apply, roll back, and prove governance for AI agents.

This specification packages AIPL as a **standard-candidate language**. It is not a public standards-body claim. The purpose is buyer-grade reviewability: a reviewer should be able to inspect policy source, grammar, AST shape, linter diagnostics, formatter output, compiler targets, and limitations without founder narration.

## Design goals

1. **Agent-native declaration.** AIPL models AI systems, agents, tools, data sources, actions, approvals, evidence, memory, deployment, and regulatory profiles.
2. **Lifecycle-first governance.** AIPL is not only an allow/deny rule file. It is source for validation, compilation, plan/apply, drift detection, rollback, evidence export, and interop targets.
3. **Fail-closed by design.** Production-like surfaces should default to denial or approval-required behavior when policy, identity, runtime, evidence, or PDP context is missing.
4. **Buyer-readable proof.** AIPL rules carry reasons, tags, evidence expectations, and source maps so outputs can be reviewed by CISO, platform engineering, legal/compliance, and buyer diligence personas.

## Top-level document

```aipl
policy "policy_name" {
  schema_version = "aipl.v1"
  version = "1.0.0"
  default = "deny"

  ai_system "system_name" { ... }
  agent "agent_name" { ... }
  tool "tool_name" { ... }
  data_source "source_name" { ... }
  action "action_name" { ... }
  approval_workflow "workflow_name" { ... }
  evidence_policy "evidence_name" { ... }
  memory_policy "memory_name" { ... }
  deployment "deployment_name" { ... }
  regulatory_profile "profile_name" { ... }

  rule "rule_name" { ... }
}
```

## Stable primitives

| Primitive | Purpose | Stability |
|---|---|---|
| `policy` | Top-level source of truth | Stable v1 |
| `ai_system` | Governed AI system boundary | Stable v1 |
| `agent` | Governed agent identity and autonomy profile | Stable v1 |
| `tool` | Tool/server/interface the agent may call | Stable v1 |
| `data_source` | Data used or touched by the agent | Stable v1 |
| `action` | Named behavior or operation to govern | Stable v1 |
| `approval_workflow` | Human/multi-party approval definition | Stable v1 |
| `evidence_policy` | Evidence capture, redaction, and retention | Stable v1 |
| `memory_policy` | Agent memory handling constraints | Stable v1 |
| `deployment` | Runtime/deployment scope and fail mode | Stable v1 |
| `regulatory_profile` | Review frameworks and evidence expectations | Stable v1 |
| `rule` | Effect, target, condition, requirement, reason, tags | Stable v1 |

## Rule semantics

Rules contain:

- `effect`: `allow` or `deny`
- `target`: `actions` and `resources`
- optional `when`: condition expression
- `require`: approval, audit, and risk constraints
- optional `reason`: buyer-readable intent
- optional `tags`: evidence/demo/compliance mapping

```aipl
rule "allow_read_only_mcp_tool_call" {
  effect = "allow"
  target {
    actions = ["mcp_read_tool_call"]
    resources = ["approved_mcp_gateway"]
  }
  when = all(eq(context.tool_risk, "medium"), eq(context.server_trust, "approved"))
  require = [audit("standard"), max_risk("medium")]
  reason = "Read-only MCP calls are allowed only through approved gateway servers."
  tags = ["mcp", "read-only", "gateway"]
}
```

## Condition expressions

AIPL v1 supports:

- logical: `all(...)`, `any(...)`, `not(...)`
- comparisons: `eq`, `neq`, `in`, `contains`, `lt`, `lte`, `gt`, `gte`
- values: strings, numbers, booleans, arrays, and references such as `context.risk_level`

## Requirements

- `approval("human" | "manager" | "dual" | custom)`
- `audit("standard" | "full" | custom)`
- `max_risk("low" | "medium" | "high" | "critical")`

## Source maps and exports

AIPL v1 compiles into multiple review/enforcement targets. Each export should include policy name, version, source hash, generatedAt timestamp, target version, limitations, and source maps back to AIPL rule IDs where feasible.

## Compatibility

AIPL v1 treats the primitives above as stable. New optional fields may be added to generic blocks without breaking parsers. Removal or semantic change of stable primitives requires migration guidance.

## Limitations

AIPL is not legal advice, regulatory certification, penetration testing proof, or production deployment approval. It is source language infrastructure for governing, simulating, enforcing, and proving agent policy lifecycle controls.
