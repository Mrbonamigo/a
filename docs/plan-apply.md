# AIPC Plan / Apply / Rollback / Drift

This document defines the PACK-04 and PACK-05 operating model. The goal is Terraform-like governance for agent policies: every state mutation starts with a deterministic plan, every production apply carries approval metadata, and every runtime/state mismatch becomes visible as drift.

## Commands

```bash
aipc plan examples/agentic/enterprise-agent-v1.aipl \
  --state ./.aipc-state \
  --out-dir ./.artifacts/plans/enterprise-agent-prod \
  --stage production

# plan exits with:
# 0 = no-op / safe
# 2 = reviewed changes exist
# 3 = blockers exist
```

```bash
aipc apply ./.artifacts/plans/enterprise-agent-prod/plan.json \
  --state ./.aipc-state \
  --approved-by security_lead,platform_owner \
  --change-reason "Enable governed external ticket creation with dual approval" \
  --actor release_manager
```

```bash
aipc drift examples/agentic/enterprise-agent-v1.aipl \
  --state ./.aipc-state \
  --runtime ./.aipc-state/policies/enterprise_agent/1.0.0/manifest.json \
  --stage production \
  --out-dir ./.artifacts/drift/enterprise-agent-prod
```

```bash
aipc rollback \
  --state ./.aipc-state \
  --policy-name enterprise_agent \
  --to-version 1.0.0 \
  --approved-by security_lead \
  --change-reason "Rollback after tool-chain drift detection" \
  --actor release_manager \
  --out-dir ./.artifacts/rollback/enterprise-agent
```

```bash
aipc suspend \
  --state ./.aipc-state \
  --policy-name enterprise_agent \
  --target tool:external_email.send \
  --reason "Temporary safety hold after external action drift" \
  --actor security_lead
```

## Plan artifacts

A plan writes:

- `plan.json`: full transition artifact with `planHash`.
- `plan-summary.md`: human-readable buyer/dev review.
- `plan-risk-delta.json`: graph-derived risk, critical paths, and compliance-gap delta.
- `plan-compliance-delta.json`: gained/lost compliance coverage.
- `plan-graph-delta.json`: permission graph node/edge/risk path delta.
- `candidate-manifest.json`, `candidate-runtime-config.json`, `candidate-graph.json`: candidate runtime artifacts to review before apply.

## Safety rules

- `apply` refuses a plan with a mismatched hash.
- `apply` refuses blocked plans.
- production apply requires `--approved-by` and `--change-reason`.
- state writes are protected by a local lock file.
- rollback creates a rollback evidence JSON under `.aipc-state/evidence/<policy>/`.
- drift returns severity `critical` when source, state, or runtime artifact disagree.

## State layout

```text
.aipc-state/
  state.json
  policies/<policy>/<version>/
    plan.json
    manifest.json
    compliance-report.json
    graph.json
    runtime-config.json
    ui-metadata.json
    policy.rego
  evidence/<policy>/
    rollback-<from>-to-<to>.json
```

## Buyer-grade interpretation

PACK-04 and PACK-05 are not just CLI plumbing. They create the governance ritual that supports the product thesis:

1. declare the intended agent behavior,
2. review the impact before it touches state,
3. apply only with accountability metadata,
4. detect drift when source/state/runtime diverge,
5. rollback or suspend when the operating environment becomes unsafe.
