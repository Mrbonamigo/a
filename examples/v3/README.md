# AIPL 3 examples

Each file is a complete module: constitution, charter, policy and the scenarios that pin
its behaviour. Scenarios run on the production evaluator, in CI and on demand:

```sh
aipc-cli test examples/v3/finance-agent.aipl
```

| File | Shows |
|---|---|
| `finance-agent.aipl` | Amount thresholds, evidence preconditions, two-person approval, quarantine of fresh counterparties. |
| `mcp-tool-governance.aipl` | Declared inventory of tools and data, server trust and pinned tool schemas as constitutional rules, sandboxed code execution, data egress by declared classification. |
| `support-pii-agent.aipl` | Redaction before sending, data residency from a signed Charter attribute, refund limits, escalation to humans. |
| `code-agent-production.aipl` | Branch protection, no self-approval, approvals by blast radius, change freeze, migrations without backup. |

Two patterns recur on purpose. A restrictive rule (`forbid`, `quarantine`) whose condition
cannot be evaluated still applies, so a missing fact never opens a door; several scenarios
leave the context out to show it. And nothing here is granted by a `require`: requirements
only narrow a permit or turn it into a deferral.
