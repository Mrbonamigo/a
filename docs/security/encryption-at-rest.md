# Encryption-at-Rest Strategy

AIPC separates product artifacts from operator-managed key material.

## Local / buyer-room demo

- SQLite and local evidence storage may be used for offline review.
- Secrets are supplied through `.env.example` copies, not committed values.
- Buyer packets should use redacted/privacy views by default.

## Enterprise deployment

- `AIPC_ENCRYPTION_KEY` must be provisioned through a secrets manager or KMS-backed injection path.
- Ledger/event payloads should store hashes and redacted payload views where possible.
- Object storage should enable WORM/object-lock when evidence immutability is required.
- KMS, OIDC and SIEM bindings are deployment concerns, not hard-coded product secrets.

## Limit

This document describes the AIPC product strategy and deployment contract. It is not a cryptographic audit or legal certification.
