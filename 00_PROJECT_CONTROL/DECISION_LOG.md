# Decision Log

## D-0001 - Roadmap R001 is authoritative

- Status: accepted by owner request.
- Effect: execute E00 through E24 in order and close only literal gates.

## D-0002 - Preserve baseline green evidence

- Status: accepted by roadmap and owner request.
- Effect: import the 145-test `passed-local` record by checksum; do not rerun it unless an invalidating dependency change occurs.

## D-0003 - Received baseline filename differs from roadmap

- Status: preserved discrepancy; no semantic decision required.
- Roadmap name: `updated_AIPC(3).zip`.
- Received name: `updated_AIPC.zip`.
- Effect: identify the actual baseline by SHA-256, not by silently renaming or assuming equivalence.

## D-0004 - Missing decisions do not stop independent work

- Status: accepted by owner request.
- Effect: add an explicit pending entry here when owner authority is necessary, continue independent scopes, and return to the pending item later.

## D-0005 - Security hardening and Post-Quantum Cryptography (Lotes 1-6)

- Status: implemented across Rust, .NET 10, TypeScript, PostgreSQL, and release signers.
- Symmetric core & DB custody: deduplicated constant-time SHA-256/HMAC-SHA256 in `aipc-crypto`; enforced append-only PostgreSQL triggers (`UPDATE`/`DELETE`/`TRUNCATE`) and `aipc_node` non-owner least privilege (`007_security_hardening.sql`); eliminated `G:\` runtime assumptions and `x-aipc-role` header trust.
- Authority, enforcement & independent verifier separation: connected AIPL `GovernanceIr` lowering directly into `DecisionEngine`, enforced live Charter/revocation/budget/TTL validation, separated `aipc-verifier` from `aipc-node` with public-only trust stores and signed `LedgerCheckpoint` anchors.
- Hybrid & stateless Post-Quantum Cryptography:
  - Rust (`aipc-authority`, `aipc-evidence`): hybrid `ecdsa-p384-sha384` + NIST FIPS 204 `ml-dsa-65` (AND logic via `ml-dsa` crate, zero P-256).
  - .NET 10 (`Aipc.Crypto.Pqc`): managed `BouncyCastle.Cryptography` 2.7.0 implementation supporting `ml-dsa-65`, NIST FIPS 205 `slh-dsa-sha2-128s`, and `ecdsa-p384-sha384` (never Windows CNG `MLDsa`/`SlhDsa` or browser WebCrypto).
  - External TrustStore pinning & canonical UTF-8: Observatory (`aipc.observatory-snapshot.v3`), Canon (`v3`), Build-Chain (`v3`), Partner Conformance (`v3`), and Reference Edition (`v2`) all require pinned external trust stores and canonical UTF-8 digesting without escaping PT-BR accents.

