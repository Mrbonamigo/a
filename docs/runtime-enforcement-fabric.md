# PACK-08 Runtime Enforcement Fabric

PACK-08 moves AIPC from compile/report into **pre-action runtime control**.

## Surfaces delivered

- HTTP PDP v1 endpoints: `/v1/decide`, `/v1/trace`, `/v1/explain`, `/v1/batch-decide`.
- Node runtime enforcement client with cache, fail-closed/fail-open mode, trace hook, and ledger-event hook.
- Python runtime contract in `packages/runtime-python/aipc_runtime.py`.
- Generic webhook adapter with runtime-input derivation and optional signature verification.
- OPA bundle emitter with Rego bridge files and test commands.
- Kubernetes admission emitter path for agent workloads.
- OpenTelemetry trace/log/metric contract and trace envelope builder.

## CLI artifact export

```bash
aipc runtime-fabric examples/agentic/mcp-tool-governance-v1.aipl \
  --out-dir .artifacts/runtime-fabric \
  --stage production
```

This writes PDP summary, runtime fabric contract, OPA files, Kubernetes admission YAML, webhook contract, OTel contract, and MCP gateway catalog/report.

## PDP behavior

Runtime decisions are evaluated before the action. The default fail mode is `closed`, which is the safest production posture. Critical integrations can opt into `fail-open` only when business continuity is more important than blocking, and that exception should be captured as governance evidence.

## Limitations

The OPA and Kubernetes outputs are integration emitters. They are not substitutes for AIPC plan/apply/drift state control, approval workflow evidence, or ledger proof bundles.
