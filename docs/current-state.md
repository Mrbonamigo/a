# AIPC Current State Inventory — PACK-00 Baseline

Generated for the Agent Governance Control Plane upgrade track.

## Baseline posture

AIPC is currently a TypeScript monorepo with a CLI-first core for policy validation, compilation, runtime decisions, semantic diff, registry lifecycle, governance events, diligence reporting, and accountability ledger proof bundles.

The baseline gate now has a reproducible local path:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

## Package inventory

| Area | Current package | Baseline responsibility |
|---|---|---|
| Language AST | `packages/aipl-ast` | Core policy types, requirements, approval syntax, compliance/report types, normalized manifest contracts, and AIPL v1 agentic block contracts. |
| Parser | `packages/aipl-parser` | Tokenizes and parses legacy AIPL policy/rule syntax plus AIPL v1 agent-native blocks. |
| Compiler | `packages/compiler` | Parses, validates, normalizes, emits Rego, maps compliance, and attaches lifecycle/approval/agentic metadata. |
| Rego emitter | `packages/rego-emitter` | Emits OPA-compatible policy output for allow/deny decisions. |
| Runtime | `packages/runtime-js` | Evaluates compiled manifests with detailed traces, approvals, precedence, and lifecycle gating. |
| Semantic diff | `packages/semantic-diff` | Detects policy/rule/target/requirement deltas and compliance deltas. |
| Registry | `packages/registry` | Immutable content-addressed policy registry with refs and promotion metadata. |
| Governance | `packages/governance-core` | Promotion, waiver, governance report, separation-of-duties checks. |
| Compliance | `packages/compliance-mapper` | Initial control coverage for EU AI Act, NIST AI RMF, and ISO 42001. |
| Diligence | `packages/diligence-reporter` | Buyer-ready technical/commercial diligence summary and markdown render. |
| Integration SDK | `packages/integration-sdk` | Programmatic policy engine and express-style middleware. |
| Accountability ledger | `packages/accountability-ledger` | Append-only hash chain, proof bundle, event verification, incident reconstruction, redaction support. |
| AIPL migrator | `packages/aipl-migrator` | v0 to v1 migration renderer that preserves runtime rule behavior while adding agent-native scaffolding. |
| Shared | `packages/shared` | Diagnostics, report summary, utility contracts. |
| CLI | `apps/cli` | Human/dev interface for validate, inspect, compile, compliance, diff, decide, evidence, registry, governance, ledger, incident, service, and migrate flows. |

## Command inventory

```bash
aipc validate <file>
aipc inspect <file>
aipc migrate <file> --from v0 --to v1 [--out-dir <dir>]
aipc compile <file> --out-dir <dir> [--stage <draft|staging|production>]
aipc compliance <file>
aipc compliance-diff <left-file> <right-file>
aipc diligence <file> --input <json-file> --out-dir <dir> [--compare-to <file>]
aipc diff <left-file> <right-file>
aipc decide <file> --input <json-file> [--trace-out <json-file>]
aipc evidence <file> --input <json-file> --out-dir <dir>
aipc ledger-record <file> --input <json-file> --ledger-dir <dir> --system-id <id>
aipc ledger-verify --ledger-dir <dir>
aipc ledger-events --ledger-dir <dir>
aipc ledger-proof --ledger-dir <dir> --out-dir <dir>
aipc incident-open --ledger-dir <dir> --decision-id <id> --system-id <id> --reason <text>
aipc incident-close --ledger-dir <dir> --incident-id <id> --system-id <id> --reason <text>
aipc incident-reconstruct --ledger-dir <dir> --incident-id <id> --out-dir <dir>
aipc register <file> --registry-dir <dir>
aipc registry-index --registry-dir <dir>
aipc registry-inspect --registry-dir <dir> --policy-name <name>
aipc governance-report --registry-dir <dir> --policy-name <name>
aipc governance-log --registry-dir <dir>
aipc promote --registry-dir <dir> --policy-name <name> --version <version> --to-stage <stage>
aipc grant-waiver --registry-dir <dir> --policy-name <name> --version <version> --granted-by <actor> --scope <scope> --change-reason <text>
aipc serve <file>
aipc serve-registry --registry-dir <dir> --policy-name <name>
```

## Example inventory

Legacy policy examples:

- `examples/finance-transfer.aipl`
- `examples/finance-transfer-v2.aipl`
- `examples/hr-payroll.aipl`
- `examples/regulated-export.aipl`
- `examples/support-pii.aipl`

Accountability examples:

- `examples/accountability/credit-insurance-ai.aipl`
- `examples/accountability/enterprise-agent.aipl`
- `examples/accountability/hiring-ai.aipl`

AIPL v1 agent-native examples added in PACK-01:

- `examples/agentic/enterprise-agent-v1.aipl`
- `examples/agentic/support-pii-agent-v1.aipl`
- `examples/agentic/finance-agent-v1.aipl`
- `examples/agentic/mcp-tool-governance-v1.aipl`

Runtime input examples:

- `examples/inputs/finance-review-approved.json`
- `examples/inputs/finance-execution-approved.json`
- `examples/inputs/finance-execution-blocked.json`

## Artifact inventory

Baseline artifacts are regenerated through:

```bash
npm run demo:all
```

The current baseline writes to `.artifacts/baseline/` and includes:

- validate outputs
- compile outputs for legacy and AIPL v1 examples
- runtime decision trace
- semantic diff report
- AIPL v1 migration output
- diligence package
- ledger event chain
- ledger verification report
- `smoke-summary.json` with file hashes

## Known baseline fixes

- Fixed accountability ledger TypeScript build failure caused by a stale `redactedPaths` reference.
- Added strict callback typings in `readLedgerEvents` so `npm run build` passes under `strict: true`.

## Release guardrail

Every future pack must leave the project in a state where this command sequence passes:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

If a future pack cannot satisfy that gate, the pack is not complete.
