# AIPC Final Demo Checklist

## Before demo

- [ ] Run npm test.
- [ ] Run npm run release:verify.
- [ ] Confirm final gate status is release-ready.
- [ ] Use buyer-safe persona when reviewer should not see raw prompts, secrets, raw payloads or mutation actions.
- [ ] Keep valuation and battlecards private/data-room only.

## Demo paths

- [ ] CISO: unsafe MCP tool-call, deny/approval, ledger event, security posture and CISO packet.
- [ ] Platform Engineering: AIPL edit, validation, compile, plan, apply, drift detection and rollback.
- [ ] Legal/Buyer: decision trace, policy version, redaction profile, evidence bundle and buyer export packet.

## What not to claim

- External identity, KMS, WORM storage and SIEM binding remain buyer-environment integrations with explicit adapter contracts.
- Security posture is enterprise-demo-ready/diligence-ready; no independent penetration test or regulatory certification is claimed.
- Valuation dossier is a negotiation artifact, not financial, legal, tax or M&A advice.
- Third-party export adapters are integration-ready formats unless official compatibility is independently validated.
