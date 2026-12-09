# AIPC Schema Contracts v1

Status: PACK-02 implementation artifact.

## Purpose

AIPC now has a versioned schema-contract layer that sits between AIPL source, compiler artifacts, runtime enforcement, UI metadata, ledger evidence, and export packages. The goal is boring in the best possible way: every critical concept has one contract, one validator, and one artifact path.

## Contract package

Package: `packages/schema`

Primary exports:

- `buildAgenticDomainModel(policy)` converts AIPL v1 blocks into a typed domain model.
- `validateSchemaContracts(policy)` validates required fields, duplicate entities, and cross references.
- `schemaDiagnosticsToCompilerDiagnostics(report)` maps `blocker` to compiler errors and preserves error/warning/info semantics.
- `buildJsonSchemaCatalog()` emits dependency-free JSON Schema catalog documents for buyer-facing and UI/API contracts.
- `buildSchemaCompatibilityMatrix()` documents how v0 and v1 behave across parser, schema, compiler, runtime, UI, ledger, and exports.

## Entity contracts

The first stable contract set includes:

- `AISystemContract`
- `AgentContract`
- `ToolContract`
- `DataSourceContract`
- `ActionSurfaceContract`
- `ApprovalWorkflowContract`
- `EvidencePolicyContract`
- `MemoryPolicyContract`
- `IncidentPolicyContract`
- `DeploymentContract`
- `RegulatoryProfileContract`

## Severity taxonomy

| Severity | Meaning | Compiler behavior |
|---|---|---|
| `info` | Helpful metadata or improvement hint | Preserved as info |
| `warning` | Buyer/demo posture issue but not unsafe enough to block | Preserved as warning |
| `error` | Contract violation that would make downstream artifacts misleading | Compile fails |
| `blocker` | Duplicate or unstable identity that breaks state/export correctness | Compile fails |

## Compatibility rules

Legacy AIPL v0 remains valid. A v0 policy compiles into the old runtime behavior and now also receives the new artifact envelopes where possible. AIPL v1 receives stricter agent-native validation and richer artifacts: `domain-model.json`, `graph.json`, `runtime-config.json`, `ui-metadata.json`, `risk-metadata.json`, and `schema-contracts-report.json`.

## Guardrail

No future layer should invent fields ad hoc. Runtime, UI, ledger, evidence exports and API models should import from this contract package or map explicitly into it.
