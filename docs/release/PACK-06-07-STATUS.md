# PACK-06 + PACK-07 Status

## Delivered

PACK-06 Agent Permission Graph:

- Added first-class `aipc graph` command.
- Added JSON, Mermaid and Graphviz DOT graph exports.
- Added graph risk review markdown export.
- Added graph diff model for policy-to-policy comparison.
- Added graph API response contracts in `apps/api/src/routes/graph.ts`.
- Preserved compiler-generated `graph.json` as the source of truth.

PACK-07 Blast Radius Simulator:

- Added `packages/blast-radius`.
- Added `aipc blast-radius` command.
- Added deterministic six-dimension score model.
- Added scenario fixtures for finance, support PII, MCP code execution, external email and browser/SaaS agent demos.
- Added markdown and JSON blast-radius exports.
- Integrated blast-radius report and delta into `aipc plan` artifacts.
- Added blast-radius API response contracts in `apps/api/src/routes/blast-radius.ts`.

## Validation

Commands expected to pass:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

## Notes

This pack intentionally keeps the simulator explainable and deterministic. No black-box risk model was introduced. The scoring is conservative and designed for buyer review, security review and roadmap continuity into PACK-08 runtime enforcement.
