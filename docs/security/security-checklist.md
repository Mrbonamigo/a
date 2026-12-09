# AIPC Security Hardening Checklist

Readiness: **demo-ready** (72/100)

- [x] **SEC-AUTH-001** — Enterprise demo authentication mode is explicit
  - Status: implemented
  - Evidence: packages/config, apps/api/src/security/auth-contract.ts, .env.example
  - Operator action: Use signed-session for controlled demo rooms; bind external-oidc during buyer integration.
- [x] **SEC-RBAC-001** — RBAC matrix covers author, reviewer, auditor, buyer and runtime service roles
  - Status: implemented
  - Evidence: rbac-matrix.json, apps/api/src/security/rbac-contract.ts
  - Operator action: Map buyer identity groups to buyer_viewer and security reviewers to security_reviewer.
- [x] **SEC-DB-001** — SQLite default with Postgres optional migration contract
  - Status: documented
  - Evidence: docs/deployment.md, apps/api/src/db/migration-plan.sql, docker-compose.yml
  - Operator action: Use SQLite for offline buyer demo; set DATABASE_URL for Postgres in shared diligence environments.
- [ ] **SEC-ENC-001** — Encryption-at-rest strategy and key status are visible
  - Status: requires-operator-config
  - Evidence: docs/security/encryption-at-rest.md, security-hardening-report.json
  - Operator action: Provide key material via environment or KMS before production-like deployment.
- [x] **SEC-RATE-001** — Rate limit defaults protect PDP and evidence export surfaces
  - Status: implemented
  - Evidence: packages/config, apps/api/src/security/rate-limit-contract.ts
  - Operator action: Tune per buyer demo size, but keep production PDP limits conservative.
- [x] **SEC-AUDIT-001** — Sensitive actions emit request IDs and audit event contracts
  - Status: implemented
  - Evidence: audit-event-catalog.json, packages/accountability-ledger, packages/ledger-v2
  - Operator action: Forward audit logs to SIEM during enterprise integration.
- [x] **SEC-PRIV-001** — Persona-based redaction profile protects buyer packets
  - Status: implemented
  - Evidence: packages/evidence-room, packages/ledger-v2, privacy-notes.md
  - Operator action: Review redaction profile before sending any packet outside the company.
- [ ] **SEC-RUNTIME-001** — Production runtime fail mode is deny-first
  - Status: requires-operator-config
  - Evidence: packages/pdp, packages/runtime-js, packages/mcp-gateway
  - Operator action: Keep AIPC_FAIL_MODE=closed outside local development.
- [x] **SEC-GRAPH-001** — Permission graph risk paths are included in security review
  - Status: implemented
  - Evidence: graph-risk-paths.json, blast-radius-report.json
  - Operator action: Export graph-risk-review.md before technical diligence.

## Disclaimers
- Security hardening artifacts describe product and deployment controls; they are not a penetration test report.
- Compliance mappings remain technical governance evidence, not legal advice or regulatory certification.
- External identity, KMS, object lock and network policy should be bound to the buyer environment during diligence or pilot integration.
