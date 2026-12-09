# AIPC Runtime Enforcement E2E

This pack connects policy lifecycle to practical enforcement surfaces. The runtime E2E does not require a live Kubernetes cluster or production MCP server. It provides deterministic demos that prove one AIPL policy can map to multiple enforcement and review paths.

## Connected surfaces

- PDP runtime decisions
- Executable MCP gateway
- Kubernetes admission review contract
- Generic webhook adapter
- Compiler/export targets: AIPC runtime JSON, OPA/Rego, Cedar, MCP policy, K8s admission, and Microsoft AGT-style export format

## Run

```bash
npm run demo:runtime-e2e
```

Output goes to:

```txt
release/demo-artifacts/runtime-e2e/runtime-e2e-report.json
release/demo-artifacts/runtime-e2e/runtime-e2e-report.md
```

## What the demo proves

1. One AIPL source creates policy identity and runtime semantics.
2. PDP decisions produce traceable final effects.
3. MCP gateway decisions and Kubernetes admission decisions point back to the same policy name/version.
4. Webhook adapters can bind generic enterprise events to the AIPC decision model.
5. Unsafe Kubernetes workload samples are denied without requiring a live cluster.

## Honest limitation

This is an E2E enforcement proof and integration contract. Buyer-specific production deployment still requires their identity provider, KMS, SIEM, cluster admission certificate wiring, runtime agent integration, and operational change-control process.
