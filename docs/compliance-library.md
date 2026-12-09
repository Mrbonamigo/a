# AIPC Compliance Library Expansion — PACK-10

PACK-10 turns the original mapper into a versioned, evidence-driven compliance library. The goal is not magical legal compliance. The library creates technical governance evidence: controls, required artifacts, source metadata, gaps, remediation and persona-specific export profiles.

## Framework packs

The library now ships seven starter packs:

| Pack | Purpose |
|---|---|
| EU AI Act | Technical governance evidence for risk classification, human oversight and traceability. |
| NIST AI RMF | Governance, mapping and measurement evidence. |
| NIST GenAI Profile | Agentic misuse, external communication and GenAI-specific control evidence. |
| ISO 42001 | AI management-system evidence, sensitive data controls and operational release discipline. |
| SOC 2 | Security and change-control evidence for agentic systems. |
| ISO 27001 | Security controls for privileged actions and incident evidence preservation. |
| OWASP Agentic Top 10 | Tool execution, data exfiltration and memory poisoning control evidence. |

## Commands

```bash
aipc compliance-library examples/agentic/finance-agent-v1.aipl \
  --out-dir .artifacts/baseline/finance-compliance-library \
  --stage production
```

Generated artifacts:

- `framework-pack-catalog.json`
- `compliance-report.json`
- `compliance-matrix.json`
- `evidence-completeness.json`
- `compliance-library-report.md`

## Guardrails

- No framework claim is emitted without pack metadata.
- Every control has evidence requirements.
- Missing evidence is explicit.
- Exports are split by persona: buyer, CISO, legal, regulator and platform engineering.
- This is technical governance evidence, not legal advice, certification or regulatory guarantee.
