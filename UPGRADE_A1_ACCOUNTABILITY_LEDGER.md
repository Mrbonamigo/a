# AIPC Upgrade A1/A2 Base — Accountability / Incident Ledger

## Positioning

This upgrade keeps the ledger inside AIPC as a premium accountability layer. It does not create a separate product. The product now presents as an AI governance compiler with an immutable accountability ledger, audit/evidence chain, incident reconstruction, and buyer-ready proof exports.

## What was added

### New package

- `packages/accountability-ledger/src/index.ts`
- `dist/packages/accountability-ledger/src/index.js`
- `dist/packages/accountability-ledger/src/index.d.ts`

The package provides:

- append-only event store;
- global/system/decision/incident hash chains;
- immutable sequence numbers;
- canonical SHA-256 hashes for payloads, source objects, evidence, and events;
- PII redaction layer with redacted payload hashes;
- tamper detection and verification reports;
- proof bundle exports;
- incident open/close flow;
- incident reconstruction packet exports.

### Event kernel

Implemented event types:

- `AI_DECISION_RECORDED`
- `POLICY_EVALUATED`
- `HUMAN_OVERRIDE_APPLIED`
- `MODEL_VERSION_CHANGED`
- `HIGH_RISK_USE_TRIGGERED`
- `INCIDENT_OPENED`
- `INCIDENT_CLOSED`
- `EVIDENCE_ATTACHED`
- `REMEDIATION_ACCEPTED`
- `DECISION_RECONSTRUCTED`
- `CONTROL_FAILURE_DETECTED`
- `ACCOUNTABILITY_ASSIGNED`
- `REDACTION_APPLIED`
- `PROOF_BUNDLE_EXPORTED`
- `LEDGER_VERIFICATION_FAILED`

### CLI commands

Added to `apps/cli/src/index.ts` and compiled into `dist/apps/cli/src/index.js`:

```bash
aipc ledger-record <file> --input <json-file> --ledger-dir <dir> --system-id <id>
aipc ledger-verify --ledger-dir <dir>
aipc ledger-events --ledger-dir <dir>
aipc ledger-proof --ledger-dir <dir> --decision-id <id> --out-dir <dir>
aipc incident-open --ledger-dir <dir> --decision-id <id> --system-id <id> --reason <text>
aipc incident-close --ledger-dir <dir> --incident-id <id> --system-id <id> --reason <text>
aipc incident-reconstruct --ledger-dir <dir> --incident-id <id> --out-dir <dir>
```

### Demo scenarios

Added three buyer-demo scenarios under `examples/accountability/`:

1. Hiring AI — sensitive decision with discrimination risk.
2. Credit / Insurance AI — high-impact financial decision.
3. Enterprise Agent — autonomous agent action needing reconstruction.

### Demo artifacts

A complete generated demo is included under:

- `.artifacts/accountability-demo/ledger/`
- `.artifacts/accountability-demo/proof/`
- `.artifacts/accountability-demo/incident/`

These show the full chain from decision recording to incident closure, proof bundle export, and buyer/legal review packet.

### Documentation

- README upgraded with an Accountability Ledger section.
- New detailed documentation: `docs/accountability-ledger.md`.

## Validation

Validated with:

```bash
node --check dist/packages/accountability-ledger/src/index.js
node --check dist/apps/cli/src/index.js
node dist/apps/cli/src/index.js ledger-verify --ledger-dir ./.artifacts/accountability-demo/ledger
node tests/run-tests.mjs
```

Current test status:

- 17 tests passing
- 0 failing

## Product boundary

The ledger creates a cryptographically verifiable evidence chain and reconstruction package. It does not claim to provide a final legal conclusion or substitute for counsel, auditor, regulator, or buyer-side due diligence.
