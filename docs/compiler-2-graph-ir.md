# Compiler 2.0 and Graph IR

Status: PACK-03 implementation artifact.

## Compiler pipeline

`compilePolicySource()` now does more than parse and emit Rego. It produces a premium artifact set suitable for runtime, UI, diligence and future plan/apply work:

1. Parse AIPL source.
2. Validate legacy rules and semantic usage.
3. Validate schema contracts.
4. Normalize into `manifest.json`.
5. Map compliance controls and evidence gaps.
6. Build Agent Permission Graph IR.
7. Build runtime config.
8. Build UI metadata.
9. Build risk metadata.
10. Return enriched compile report metadata.

## New artifacts

| Artifact | Purpose |
|---|---|
| `manifest.json` | Runtime/registry normalized manifest |
| `graph.json` | Agent → tool → data → action → approval → evidence graph |
| `graph.mmd` | Mermaid export for quick visual inspection |
| `runtime-config.json` | PDP/runtime-ready policy decision surfaces and tool risk index |
| `ui-metadata.json` | Command Center and screen metadata for the future premium UI |
| `risk-metadata.json` | Graph risk paths and compliance gap summary |
| `domain-model.json` | Typed agentic domain model from schema contracts |
| `schema-contracts-report.json` | Required-field/reference validation report |
| `json-schemas.json` | JSON Schema catalog for contracts |
| `policy.rego` | OPA-compatible policy output |
| `compliance-report.json` | Compliance mapper output |
| `compile-report.json` | Diagnostics plus pipeline/entity/risk/migration metadata |

## CLI

Default compile emits the full set:

```bash
node dist/apps/cli/src/index.js compile examples/agentic/mcp-tool-governance-v1.aipl --out-dir .artifacts/demo --stage staging
```

Selective emission is available:

```bash
node dist/apps/cli/src/index.js compile examples/agentic/mcp-tool-governance-v1.aipl --out-dir .artifacts/demo --emit manifest,graph,runtime,ui,compliance
```

## Graph IR shape

Package: `packages/graph-engine`

Core types:

- `PermissionGraph`
- `PermissionGraphNode`
- `PermissionGraphEdge`
- `PermissionGraphRiskPath`
- `RuntimeConfigArtifact`
- `UiMetadataArtifact`

The graph is intentionally buyer-readable. Nodes represent policies, rules, agents, tools, data sources, actions, approvals, evidence policies and compliance controls. Edges make permissions, requirements and coverage visible.

## Risk paths

The first risk detector flags:

- external/high-impact action paths without approval linkage
- restricted/confidential data paths without explicit evidence linkage
- agents without owners
- high-impact tools without approval edges
- allow rules without evidence paths

This is not yet the full PACK-07 Blast Radius Simulator. It is the graph-aware foundation that makes PACK-04/05 plan/apply and PACK-07 blast-radius materially easier.
