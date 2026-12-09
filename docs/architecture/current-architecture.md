# AIPC Current Architecture — PACK-00

## Textual architecture diagram

```text
AIPL source files
  │
  ▼
packages/aipl-parser
  │  parse legacy rules + AIPL v1 agentic blocks
  ▼
packages/aipl-ast
  │  typed policy document + normalized manifest contracts
  ▼
packages/compiler
  │  validate → normalize → attach lifecycle/approval/agentic metadata
  ├──────────────► packages/rego-emitter → policy.rego
  ├──────────────► packages/compliance-mapper → compliance-report.json
  └──────────────► normalized manifest → runtime/registry/UI-ready artifact

Normalized manifest
  ├──────────────► packages/runtime-js → decision trace / allow-deny result
  ├──────────────► packages/semantic-diff → change/compliance deltas
  ├──────────────► packages/registry → immutable content-addressed storage
  ├──────────────► packages/governance-core → promotion/waiver reports
  ├──────────────► packages/diligence-reporter → buyer-ready report
  ├──────────────► packages/integration-sdk → programmatic engine/middleware
  └──────────────► packages/accountability-ledger → hash-chain events/proofs/incidents

apps/cli
  ├──────────────► validates, compiles, migrates, decides, diffs, exports evidence
  ├──────────────► registers/promotes policies
  ├──────────────► records/verifies ledger evidence
  └──────────────► serves minimal HTTP policy decision endpoints
```

## Runtime decision flow

```text
RuntimeInput
  │
  ▼
evaluateManifestDetailed(manifest, input)
  │
  ├─ lifecycle gate: is the manifest allowed for the requested stage?
  ├─ rule matching: action/resource + condition evaluation
  ├─ requirement checks: approval, audit, max_risk
  ├─ precedence: most_specific_wins_deny_tiebreak
  └─ trace output: finalEffect, winningRules, skipped requirements, approvals used
```

## Evidence flow

```text
Compiled policy + runtime decision trace
  │
  ├─ evidence command → manifest/compliance/decision/evidence package
  ├─ diligence command → buyer summary + compliance + trace + change summary
  └─ ledger-record → append-only event chain
        ├─ ledger-verify → tamper detection
        ├─ ledger-proof → selected proof bundle
        └─ incident-reconstruct → timeline + accountability map + control failure matrix
```

## Current constraints

- The current registry is local filesystem-based.
- The service layer is a minimal HTTP adapter inside the CLI, not a full enterprise API app yet.
- AIPL v1 support is intentionally backward-compatible and metadata-first in PACK-01; graph IR, plan/apply, blast-radius, MCP gateway, and UI command center remain future packs.
- Compliance outputs are technical governance evidence, not legal opinions.

## Architecture principle for future packs

Every new layer must either strengthen enforcement, evidence, explainability, runtime integration, or buyer self-comprehension. Decorative complexity is not accepted as product depth.
