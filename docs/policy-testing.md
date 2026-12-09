# AIPC Policy Test Harness — PACK-11

PACK-11 adds a test harness for policy behavior. It lets engineering teams test agent decisions like code: expected final effect, approval requirements, denial reasons, evidence requirements, risk levels, compliance gaps and ledger-event expectations.

## Test suite format

A suite is JSON today and intentionally YAML-compatible in shape so it can be expanded later without changing the mental model.

```json
{
  "schemaVersion": "aipc.policy-test-suite.v1",
  "name": "finance-agent-governance-regression",
  "coverageThreshold": 90,
  "tests": [
    {
      "name": "medium-risk finance review is allowed",
      "input": {
        "action": "review_transfer",
        "resource": "payment_request",
        "actor": { "department": "finance" },
        "context": { "risk_level": "medium" },
        "audit": { "level": "standard" }
      },
      "expect": {
        "final_effect": "allow",
        "evidence_required": true
      }
    }
  ]
}
```

## Command

```bash
aipc test examples/agentic/finance-agent-v1.aipl \
  --tests examples/tests/finance-agent.policy-tests.json \
  --coverage \
  --regression \
  --out-dir .artifacts/baseline/finance-policy-tests \
  --stage production
```

Generated artifacts:

- `policy-test-report.json`
- `policy-test-report.md`
- `policy-coverage.json`
- `golden-traces.json`

## Coverage dimensions

- Rule coverage
- Risky path coverage
- Deny coverage
- Approval coverage
- Evidence coverage

## Gate behavior

The command exits with:

- `0` when assertions and coverage pass.
- `2` when assertions pass but coverage fails.
- `3` when one or more tests fail.

This gives CI a clean gate without pretending that passing tests proves universal safety.
