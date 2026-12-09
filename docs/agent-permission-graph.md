# Agent Permission Graph

PACK-06 turns the compiler graph artifact into a buyer-grade review surface. The graph links:

agent -> tool -> data_source/action -> approval_workflow -> evidence_policy -> compliance_control

## CLI

```bash
aipc graph examples/agentic/mcp-tool-governance-v1.aipl \
  --out-dir ./.artifacts/graph \
  --format json,mermaid,dot
```

With comparison:

```bash
aipc graph examples/agentic/mcp-tool-governance-v1.aipl \
  --compare-to examples/agentic/enterprise-agent-v1.aipl \
  --out-dir ./.artifacts/graph-diff
```

## Generated artifacts

- `graph.json`: machine-readable permission graph.
- `graph-risk-paths.json`: detected high-risk paths.
- `graph.mmd`: Mermaid diagram.
- `graph.dot`: Graphviz DOT diagram.
- `graph-risk-review.md`: CISO/buyer-readable explanation.
- `graph-diff.json`: optional graph version comparison.

## Risk path types

- external action path
- restricted data path
- no owner path
- no evidence path
- missing approval path
- tool-chain escalation path

## Acceptance rule

The graph must be understandable without founder narration. A reviewer should be able to open `graph-risk-review.md`, inspect the risky edge path, and understand which approval/evidence control closes the exposure.
