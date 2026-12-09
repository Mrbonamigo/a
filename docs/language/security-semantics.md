# AIPL Security Semantics

AIPL security semantics are intentionally conservative. In production-like modes, missing policy, missing PDP context, missing approval, missing evidence, missing runtime identity, or changed tool schema should result in deny, approval required, drift candidate, or fail-closed behavior.

## Semantic anchors

- **Policy source hash:** every emitted target should reference the AIPL source/manifest hash.
- **Rule source map:** every exported runtime rule should map back to an AIPL rule ID or declared limitation.
- **Approval semantics:** approval is a requirement, not decorative metadata.
- **Audit semantics:** audit requirements imply evidence capture and reviewability.
- **Risk semantics:** `max_risk` constrains actions by runtime context and should not be bypassed by target emitters.
- **Redaction semantics:** buyer/legal exports should preserve proof while removing prompts, secrets, and raw sensitive payloads.

## Honest boundaries

AIPL is a governance language and compiler substrate. It does not by itself certify a production deployment, replace independent security review, or provide legal/regulatory advice.
