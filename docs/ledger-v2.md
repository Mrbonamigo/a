# PACK-13 — Accountability Ledger v2

Ledger v2 adds proof-grade transfer artifacts on top of the existing append-only hash-chain ledger.

## Command

```bash
aipc ledger-v2-export \
  --ledger-dir .artifacts/baseline/ledger \
  --out-dir .artifacts/baseline/ledger-v2 \
  --scope finance_ai \
  --retention-days 2555 \
  --legal-hold
```

Verification:

```bash
aipc ledger-v2-verify \
  --ledger-dir .artifacts/baseline/ledger \
  --checkpoint .artifacts/baseline/ledger-v2/merkle-checkpoint.json
```

## Artifacts

- `merkle-checkpoint.json`
- `signed-events.json`
- `privacy-views.json`
- `storage-adapters.json`
- `retention-policy.json`
- `legal-hold-policy.json`
- `ledger-v2-verification.json`
- `ledger-v2-review.md`

## Privacy views

- `full`: full internal event view.
- `redacted`: hash-first view with sensitive payload omitted.
- `counsel`: review-oriented view with payload summary and accountability fields.
- `buyer`: diligence-safe view focused on hashes, policy identity, risk class, and evidence summary.
- `regulator`: technical governance view with policy/risk/evidence fields.

## Storage adapters

Ledger v2 declares a storage adapter catalog: local filesystem is implemented for demo/offline diligence, while SQLite, Postgres, and object-storage/WORM paths are contract-ready for enterprise hardening.

## Boundary

Local signatures are technical demo signatures. They should be replaced by KMS/HSM or buyer-approved signing infrastructure when legal-grade reliance is required.
