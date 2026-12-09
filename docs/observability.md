# AIPC Observability, SIEM and Trace Layer

AIPC emits governance traces that connect API, PDP, MCP gateway, K8s admission, webhook adapter, ledger events and evidence exports through shared request ids, trace ids, policy hashes and policy versions.

## What this proves

- A runtime decision is not an isolated log line.
- Every decision can be tied back to a policy version and policy hash.
- SIEM exports can preserve forensic linkage without exposing raw prompts, secrets or raw runtime payloads.
- Incident review can reconstruct timeline, policy state, final effect, approval status and evidence references.

## Commands

```bash
npm run observability:demo
```

Generated outputs:

- `release/demo-artifacts/observability/trace-chain.json`
- `release/demo-artifacts/observability/trace-chain.md`
- `release/demo-artifacts/observability/siem-generic-jsonl.jsonl`
- `release/demo-artifacts/observability/siem-splunk.jsonl`
- `release/demo-artifacts/observability/siem-sentinel.json`
- `release/demo-artifacts/observability/siem-datadog.json`
- `release/demo-artifacts/observability/incident-reconstruction-report.md`

## Trace identity

Every trace event carries:

- `requestId`
- `traceId`
- `spanId`
- `policyName`
- `policyVersion`
- `policyHash`
- `surface`
- `finalEffect` where applicable

## Redaction model

The default demo export is `forensic-redacted`. It preserves hashes and governance metadata while avoiding raw prompts, tokens, secrets, raw sensitive payloads and raw long-form runtime values.

## Buyer-integration boundary

AIPC provides SIEM-ready event shapes and export samples. Binding to a buyer's Splunk, Sentinel, Datadog, WORM storage, KMS or SOC pipeline remains buyer-environment integration work unless separately implemented during diligence.
