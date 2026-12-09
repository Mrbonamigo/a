# AIPC Limitations and Responsibilities

Generated: 2026-05-31T00:00:00.000Z
Policy context: mcp_tool_governance
Audience: All reviewers, especially legal, security, M&A and buyer integration teams.
Purpose: State honest boundaries around production integration, certification, legal/regulatory advice, external identity, KMS and SIEM binding.

## Product boundaries

Audience: All reviewers

AIPC provides a policy lifecycle/control-plane asset with demo-ready and integration-ready surfaces. It does not claim live production deployment inside a buyer environment unless that environment has been integrated and reviewed.

## No certification claim

Audience: Legal/security reviewer

AIPC should not be described as independently penetration-tested, legally certified, regulator-approved or officially compatible with third-party platforms unless such review or approval is later obtained.

## Buyer integration responsibilities

Audience: Buyer technical team

OIDC/SSO, KMS, WORM storage, SIEM binding, production Kubernetes admission, data retention policies and enterprise incident processes must be bound to the buyer environment.

## Strength-preserving phrasing

Audience: Commercial/legal reviewer

Frame limitations as integration boundaries and review responsibilities, not product weakness. The asset is built for transferability and diligence, while production hardening depends on the acquiring environment.

## Caveats
- This document is not legal, financial, regulatory or security certification advice.
- Any public or buyer-facing claim should remain tied to implemented evidence, generated artifacts or explicitly marked roadmap/integration status.
