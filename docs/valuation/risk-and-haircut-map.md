# AIPC Risk and Haircut Map

**Confidentiality:** private-data-room-only

| Risk | Haircut pressure | Mitigation | Evidence |
|---|---|---|---|
| Limited/no ARR means traditional SaaS revenue multiples are not the right proof mechanism. | medium | Frame as strategic IP/control-plane asset with transferable product evidence, not ARR business sale. | docs/valuation/AIPC-Valuation-Dossier.md |
| Interop adapters can be mistaken for official vendor compatibility. | low | Explicitly label outputs as export adapters/integration-ready formats unless formal validation exists. | docs/interop/target-matrix.md |
| Buyer may expect fully bound identity/KMS/SIEM/WORM integrations. | medium | Ship adapter contracts, deployment profiles, limitations docs and security posture summary with honest buyer-integration boundaries. | docs/manuals/AIPC-Limitations-and-Responsibilities.md |
| Standard-option value is strategic and not externally proven through market adoption yet. | high | Separate version-new defensible range from standard-option discussion and use the latter only with buyers that can extract category-control value. | docs/valuation/standard-option-thesis.md |
| Security score can be overread as penetration test or certification. | low | Use enterprise-demo-ready language and keep non-certification caveats visible. | release/security/security-posture-summary.md |

## Required evidence before external use

- Run npm test and attach release/test-results/test-summary.json.
- Run npm run release:verify and attach release/final-verification-report.json.
- Run npm run final:hard-polish and attach release/final-gate-v2-report.json.
- Review buyer-specific claims with counsel/advisor before sending to external parties.
- Keep this dossier inside controlled data room or tightly scoped private buyer communications.
