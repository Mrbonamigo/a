# AIPC Security Posture Summary v2

Readiness: **enterprise-demo-ready**
Score: **96/100**
Blockers: **0**
Warnings: **0**

## Implemented controls
- **SEC-FAIL-CLOSED-002** — Production-like runtime fails closed by default
- **SEC-ENC-002** — Local AES-256-GCM encryption-at-rest primitive plus KMS adapter contract
- **SEC-SESSION-002** — Signed session token helper with expiry and HMAC verification
- **SEC-OIDC-002** — OIDC provider adapter contract for Entra, Okta, Auth0 and generic OIDC
- **SEC-HEADERS-002** — Security headers and request ID middleware contracts
- **SEC-SECRETS-002** — Secret scanner detects tokens, private keys and raw secret assignments
- **SEC-SBOM-002** — Dependency inventory/SBOM-lite artifact generated for release review
- **SEC-AUTH-001** — Enterprise demo authentication mode is explicit
- **SEC-RBAC-001** — RBAC matrix covers author, reviewer, auditor, buyer and runtime service roles
- **SEC-DB-001** — SQLite default with Postgres optional migration contract
- **SEC-ENC-001** — Encryption-at-rest strategy and key status are visible
- **SEC-RATE-001** — Rate limit defaults protect PDP and evidence export surfaces
- **SEC-AUDIT-001** — Sensitive actions emit request IDs and audit event contracts
- **SEC-PRIV-001** — Persona-based redaction profile protects buyer packets
- **SEC-RUNTIME-001** — Production runtime fail mode is deny-first
- **SEC-GRAPH-001** — Permission graph risk paths are included in security review

## Residual risks / buyer integration boundaries
- **SEC-KMS-BUYER-001** (buyer-integration) — Buyer KMS binding: AIPC ships adapter contracts; final key custody belongs to buyer environment.
- **SEC-OIDC-BUYER-001** (buyer-integration) — External identity provider binding: OIDC issuer, audience and groups must be provided by buyer.
- **SEC-PENTEST-001** (external-review) — Independent penetration test: This release includes hardening evidence but does not claim independent pen-test certification.

## Boundary
Enterprise-demo-ready means stronger defaults, tests and evidence for diligence. It is not a security certification, legal opinion, regulatory approval or independent penetration test.
