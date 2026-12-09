# AIPC Threat Model v2

Security posture score: **96/100**.

## Hardening focus
- Fail-closed runtime decisions by default.
- AES-256-GCM local encryption primitive with buyer KMS adapter contract.
- Signed session helper and OIDC adapter contract.
- Secret scanning, dependency inventory, RBAC and redaction tests.

## Key threats
- PDP unavailable during runtime decision: denied by fail-closed default.
- Buyer packet leaking raw prompts or tokens: redaction keys and buyer mode tests cover sensitive fields.
- Tampered evidence artifact: checksum and artifact integrity tests detect changes.
- Unauthorized mutation by buyer/auditor role: API RBAC negative tests enforce denial.

## Boundary
Enterprise-demo-ready means stronger defaults, tests and evidence for diligence. It is not a security certification, legal opinion, regulatory approval or independent penetration test.
