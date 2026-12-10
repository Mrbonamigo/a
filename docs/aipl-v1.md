# AIPL v1 Agent-Native Language — PACK-01

> Legacy dialect, kept for reference. The current language is [AIPL 3](language/aipl-3.md).

AIPL v1 extends legacy rule-based AIPC policies with explicit agent-governance entities. The goal is to describe who the agent is, what tools it can touch, which data it may access, which approvals are required, what evidence must be retained, how memory behaves, and how deployment is controlled.

AIPL v1 is still declarative. It is not a general-purpose programming language.

## Compatibility rule

Legacy policies continue to compile. When no `schema_version` is provided and no agent-native blocks are present, the parser treats the policy as `aipl.v0`.

A v1 policy declares:

```aipl
policy "example_agent_policy" {
  schema_version = "aipl.v1"
  version = "1.0.0"
  default = "deny"

  ai_system "example_system" {
    owner = "platform_ai"
    department = "security"
    stage = "production"
    risk_class = "high"
    regulatory_profile = "enterprise_ai_profile"
  }

  agent "example_agent" {
    owner = "platform_ai"
    autonomy = "supervised_action"
    tools = ["ticket.create", "email.draft"]
    allowed_actions = ["create_ticket", "draft_external_email"]
    forbidden_actions = ["send_external_email"]
    approvals = ["external_comms_dual"]
    evidence = "agent_decision_evidence"
  }

  rule "allow_ticket_creation" {
    effect = "allow"
    target {
      actions = ["create_ticket"]
      resources = ["service_desk_ticket"]
    }
    when = eq(actor.department, "support")
    require = [audit("standard"), max_risk("medium")]
    reason = "Internal support ticket creation is allowed with standard audit."
    tags = ["agent", "ticketing"]
  }
}
```

## Supported agent-native blocks

| Block | Purpose |
|---|---|
| `ai_system` | Groups agents, owners, stage, risk class, and regulatory profile. |
| `agent` | Defines operational identity, autonomy, tools, actions, approvals, evidence, and memory references. |
| `tool` | Defines callable surfaces, server/trust context, risk, actions, data access, and approval needs. |
| `data_source` | Defines data classification, PII posture, retention, and allowed agents. |
| `action` | Defines action surfaces for later graph/blast-radius packs. |
| `approval_workflow` | Defines human gates, roles, timeouts, expiry, and required evidence. |
| `evidence_policy` | Defines logging, hashing, retention, and redaction behavior. |
| `memory_policy` | Defines memory scope, allowed fields, forbidden fields, TTL, and poisoning checks. |
| `incident_policy` | Defines triggers, severity, owner, reconstruction, and export packet expectations. |
| `deployment` | Defines stage, allowed decision stages, fail mode, rollout, and rollback behavior. |
| `regulatory_profile` | Defines jurisdictions, frameworks, risk type, and evidence level. |

## Parser behavior

The parser accepts scalar fields, arrays of scalars, and nested object blocks.

```aipl
agent "claims_review_agent" {
  owner = "claims_ops"
  tools = ["claims_db.read", "email.draft"]
  evidence {
    log_tool_calls = true
    hash_inputs = true
    retention_days = 365
  }
}
```

## Compiler behavior

The compiler preserves agent-native blocks in `manifest.agentic`:

- `systems`
- `agents`
- `tools`
- `dataSources`
- `actions`
- `approvalWorkflows`
- `evidencePolicies`
- `memoryPolicies`
- `incidentPolicies`
- `deployments`
- `regulatoryProfiles`

Runtime rule behavior is still driven by `rule` blocks in this pack. Later packs will turn the preserved agentic metadata into Graph IR, plan/apply deltas, blast-radius scoring, MCP governance, and UI metadata.

## Reading v1 sources today

The TypeScript CLI that rewrote v0 files to v1 was removed in AIPC v3. Legacy sources are
read by the Rust CLI, which checks them and prints the migrated IR:

```bash
cargo run -p aipc-cli -- check examples/finance-transfer.aipl
cargo run -p aipc-cli -- migrate examples/finance-transfer.aipl
```

New policies are written in AIPL 3; see [language/aipl-3.md](language/aipl-3.md).

## Buyer-safety language

AIPL v1 does not claim legal compliance by itself. It creates structured technical governance evidence that can be reviewed, mapped, exported, and enforced by future runtime layers.
