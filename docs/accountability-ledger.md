# AIPC Accountability Ledger Premium Layer

## Product position

This upgrade is not a separate asset. It is a premium layer inside AIPC that turns policy compilation and runtime decisions into a verifiable accountability record.

The commercial thesis is simple:

> AIPC does not only compile AI governance policy. It reconstructs what happened, which policy was active, who was accountable, what evidence existed, and whether the evidence chain was altered.

## What it records

Every accountability event can bind together:

- decision ID
- timestamp
- event actor
- human responsible
- system owner
- department
- system ID
- model ID and model version
- policy name and version
- prompt / policy pack version
- detected risk class
- evidence hash
- source object hash
- immutable ledger sequence
- previous global hash
- previous system hash
- previous decision hash
- previous incident hash

## Event types

Core events:

- `AI_DECISION_RECORDED`
- `POLICY_EVALUATED`
- `HUMAN_OVERRIDE_APPLIED`
- `MODEL_VERSION_CHANGED`
- `HIGH_RISK_USE_TRIGGERED`
- `INCIDENT_OPENED`
- `INCIDENT_CLOSED`
- `EVIDENCE_ATTACHED`
- `REMEDIATION_ACCEPTED`

Valuation-positive events added for buyer clarity:

- `DECISION_RECONSTRUCTED`
- `CONTROL_FAILURE_DETECTED`
- `ACCOUNTABILITY_ASSIGNED`
- `REDACTION_APPLIED`
- `PROOF_BUNDLE_EXPORTED`
- `LEDGER_VERIFICATION_FAILED`

## Ledger model

The ledger is local and zero-dependency. It writes:

- `index.json` — current ledger heads by global, system, decision, and incident scope
- `events.ndjson` — append-only event stream
- `events/*.json` — individually inspectable event records

Each event has:

- `payloadHash` — hash of the original event payload
- `redactedPayloadHash` — hash of stored redacted payload, when redaction is enabled
- `eventHash` — canonical hash of the full event body excluding `eventHash`
- scope-specific previous hashes for tamper detection

This is intentionally not blockchain, not Web3, and not external notarization. It is a clean local proof chain suitable for buyer demos, audit review, legal review, and later external notarization adapters.

## CLI commands

### Record a decision

```bash
node dist/apps/cli/src/index.js ledger-record examples/accountability/hiring-ai.aipl \
  --input examples/accountability/hiring-ai-input.json \
  --ledger-dir ./.accountability-ledger \
  --system-id hiring-ai-screening-prod \
  --model-id candidate-screening-agent \
  --model-version 2026.04.0 \
  --actor agent-hiring-screen-01 \
  --human-responsible recruiter-lead@example.com \
  --system-owner talent-operations \
  --system-department talent \
  --stage production \
  --redact-paths decisionTrace.input.data.candidate_name,decisionTrace.input.data.candidate_id
```

### Verify integrity

```bash
node dist/apps/cli/src/index.js ledger-verify --ledger-dir ./.accountability-ledger
```

### Open an incident

```bash
node dist/apps/cli/src/index.js incident-open \
  --ledger-dir ./.accountability-ledger \
  --decision-id <decision-id> \
  --system-id hiring-ai-screening-prod \
  --reason "Sensitive attribute use detected in hiring AI decision" \
  --actor risk-reviewer \
  --human-responsible recruiter-lead@example.com \
  --system-owner talent-operations
```

### Close an incident with remediation

```bash
node dist/apps/cli/src/index.js incident-close \
  --ledger-dir ./.accountability-ledger \
  --incident-id <incident-id> \
  --decision-id <decision-id> \
  --system-id hiring-ai-screening-prod \
  --reason "Review completed" \
  --remediation "Disable sensitive attribute feature and require recruiter override review" \
  --accepted-by talent-risk-owner
```

### Reconstruct incident

```bash
node dist/apps/cli/src/index.js incident-reconstruct \
  --ledger-dir ./.accountability-ledger \
  --incident-id <incident-id> \
  --out-dir ./.artifacts/accountability-incident
```

Artifacts:

- `incident-reconstruction.json`
- `incident-timeline.json`
- `accountability-map.json`
- `control-failure-matrix.json`
- `evidence-packet.json`
- `buyer-legal-review-packet.md`

### Export proof bundle

```bash
node dist/apps/cli/src/index.js ledger-proof \
  --ledger-dir ./.accountability-ledger \
  --decision-id <decision-id> \
  --out-dir ./.artifacts/accountability-proof
```

Artifacts:

- `proof-bundle.json`
- `ledger-verification.json`

## Demo scenarios

The buyer demo scenarios live in `examples/accountability/`.

| Scenario | File | Commercial proof |
|---|---|---|
| Hiring AI | `hiring-ai.aipl` | fundamental-rights risk, sensitive decision reconstruction, redaction |
| Credit / Insurance AI | `credit-insurance-ai.aipl` | high-impact financial decision, dual-control failure evidence |
| Enterprise Agent | `enterprise-agent.aipl` | autonomous action, incident reconstruction, remediation evidence |

## Legal and compliance boundary

AIPC produces technical evidence packets, governance reconstruction, tamper detection, and audit-ready artifacts. It does not provide legal advice, legal conclusions, or a guarantee of compliance.
