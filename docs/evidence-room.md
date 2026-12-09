# AIPC Evidence Room

PACK-14 turns generated technical artifacts into diligence packets for buyer, CISO, legal/compliance, platform engineering and regulator-style review.

## Why this exists

AIPC should not require founder narration to prove value. The Evidence Room collects the policy manifest, permission graph, blast-radius report, compliance matrix, decision traces, policy tests, attack simulations, ledger proof, runtime contracts and limitation notes into reviewable exports.

## Command

```bash
aipc evidence-room examples/agentic/finance-agent-v1.aipl \
  --input examples/inputs/finance-execution-approved.json \
  --tests examples/tests/finance-agent.policy-tests.json \
  --out-dir .artifacts/evidence-room \
  --stage production
```

## Outputs

- `evidence-room-manifest.json`: machine-readable master bundle.
- `artifact-index.json`: checksum-oriented artifact index without embedded payloads.
- `evidence-completeness-score.json`: present/missing evidence score and interpretation.
- `evidence-room-summary.md`: master human review summary.
- `offline-review.html`: self-contained buyer-review page.
- `pdf-render-notes.md`: safe PDF rendering guidance.
- `buyer-summary-packet.md/json`
- `ciso-packet.md/json`
- `legal-compliance-packet.md/json`
- `platform-engineering-packet.md/json`
- `regulator-technical-packet.md/json`

## Completeness scoring

Required buyer-grade evidence currently includes manifest, graph, blast radius, compliance, runtime decision trace, policy tests, attack simulation, ledger proof and limitation notes. Missing artifacts are not hidden; they are listed as missing so the room protects credibility instead of pretending completeness.

## Boundary

AIPC produces technical governance evidence. It does not produce legal advice, guarantee statutory compliance, prove invulnerability, replace qualified counsel or substitute external notarization.
