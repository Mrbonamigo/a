# Battlecard: agent identity layers

**Classification:** private/data-room only

## Acknowledge strengths
- Identity layers solve a foundational enterprise question: who or what is the agent?
- They can integrate naturally with access management, audit, workload identity, and enterprise security operations.

## AIPC differentiation
- AIPC starts after identity: what may this agent do, under what policy version, after which approvals, with which evidence, and with what rollback path?
- AIPL can reference identity context without becoming only an identity product.
- Decision traces and evidence packets preserve policy hashes and actor context for buyer review.

## Acquisition logic
- An identity/security buyer could acquire AIPC to add behavior-governance and evidence lifecycle on top of agent identity.
- This can convert identity into governed action, not only authenticated presence.

## Buyer proof path
- openapi/aipc-control-plane-api.json
- release/demo-artifacts/observability/trace-chain.md
- docs/security/security-hardening-report-v2.json

## Do not say publicly
- Do not claim identity is unnecessary.
- Do not claim AIPC has full buyer identity-provider certification.
- Do not blur identity integration stubs with completed production integrations.

## Caveats
- External identity binding remains buyer-environment integration unless separately completed.
