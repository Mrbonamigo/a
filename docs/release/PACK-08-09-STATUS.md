# PACK-08 + PACK-09 Release Status

## Scope

Delivered the next two roadmap packs for AIPC Agent Governance Control Plane.

- PACK-08: Runtime Enforcement Fabric
- PACK-09: MCP Gateway first-class

## PACK-08 delivered

- `packages/pdp` with decision, trace, explain, batch-decision, caching, fail mode, and ledger-ready PDP events.
- HTTP PDP routes added to CLI server: `/v1/decide`, `/v1/trace`, `/v1/explain`, `/v1/batch-decide`.
- Node runtime enforcement client added to `packages/integration-sdk`.
- Python runtime contract added in `packages/runtime-python`.
- `packages/webhook-adapter` for generic event-to-runtime-input enforcement.
- `packages/opa-bundle` for OPA bridge artifacts and test command metadata.
- `packages/k8s-admission` for validating webhook emitter path.
- `packages/otel-adapter` for trace/log/metric envelope contracts.
- CLI command: `aipc runtime-fabric`.

## PACK-09 delivered

- `packages/mcp-gateway` with MCP tool catalog, risk classifier, server trust model, schema trust checks, tool governance evaluation, and ledger-ready events.
- Example MCP tool calls under `examples/mcp`.
- CLI command: `aipc mcp-govern`.
- Documentation: `docs/mcp-governance.md`.

## Validation

Expected validation commands:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

Current test suite target after this pack: 28 tests passing.

## Gate

The runtime is now integration-ready enough for buyer/demo technical diligence, with clear limitation notes. MCP governance is present as a first-class surface rather than an afterthought.
