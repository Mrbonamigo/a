# Blast Radius Simulator

PACK-07 adds an explainable blast-radius simulator for agentic governance. It answers the buyer question: what is the worst plausible operational exposure if this agent acts with the current permissions?

## CLI

```bash
aipc blast-radius examples/agentic/finance-agent-v1.aipl \
  --scenario examples/scenarios/finance-agent-blast-radius.json \
  --out-dir ./.artifacts/blast-radius
```

## Dimensions

The simulator scores six deterministic dimensions from graph metadata plus optional scenario inputs:

1. financial exposure
2. data exposure
3. external action exposure
4. regulatory exposure
5. tool-chain escalation
6. human oversight gap

Each dimension produces score, level, explanation, contributing factors and required controls. The global score is the rounded average of the six dimensions.

## Scenario fixtures

- `examples/scenarios/finance-agent-blast-radius.json`
- `examples/scenarios/support-pii-blast-radius.json`
- `examples/scenarios/mcp-code-exec-blast-radius.json`
- `examples/scenarios/external-email-agent-blast-radius.json`
- `examples/scenarios/browser-saas-agent-blast-radius.json`

## Plan integration

`aipc plan` now emits:

- `plan-blast-radius-delta.json`
- `candidate-blast-radius.json`

This makes blast-radius movement visible before apply, alongside semantic, compliance, risk and graph deltas.

## Limitation note

Blast radius is an explainable governance simulator, not actuarial loss modelling and not a legal conclusion. It is intentionally conservative for external actions, restricted data, code execution, admin actions, financial actions and missing human approvals.
