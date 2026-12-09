# PACK-02 + PACK-03 Status

## Scope delivered

### PACK-02: Domain model and schema contracts

- Added `packages/schema`.
- Added typed agentic contracts for AI systems, agents, tools, data sources, actions, approval workflows, evidence policies, memory policies, incident policies, deployments and regulatory profiles.
- Added contract validation with `info`, `warning`, `error`, and `blocker` taxonomy.
- Added schema compatibility matrix for v0/v1 parser, schema, compiler, runtime, UI, ledger and exports.
- Added JSON Schema catalog generation.
- Added domain model output artifact.
- Tightened AIPL v1 examples so referenced tools exist explicitly.

### PACK-03: Compiler 2.0 and Graph IR

- Added `packages/graph-engine`.
- Added `packages/compiler-diagnostics`.
- Compiler now emits graph, runtime config, UI metadata, risk metadata, domain model, schema report and JSON schemas.
- CLI compile now supports `--emit` and produces `graph.mmd` Mermaid output.
- Compile report now includes pipeline, entity coverage, risk hints, migration hints and artifact plan.
- Added graph reconstruction tests and schema contract tests.

## Validation

Validated commands:

```bash
npm ci
npm run check
npm test
npm run test:integration
```

Expected test count after this pack: 22 tests passing.

## Remaining intended next step

PACK-04 + PACK-05: Plan engine, then apply/rollback/drift state engine.
