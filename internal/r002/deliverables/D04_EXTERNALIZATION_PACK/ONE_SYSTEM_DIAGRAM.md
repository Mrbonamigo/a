# One-system diagram

```mermaid
flowchart LR
  I["Identity inputs\nOIDC · SPIFFE · enterprise IdP"] --> A["AUTHOR\nAIPL · typed forms"]
  A --> S["Semantic spine\nLossless CST · Typed AST\nCanonical Form · Governance IR"]
  S --> G["GOVERN\nConstitution · Charter · Policy\nobserve · simulate · plan · approve"]
  G --> D["Decision\neffect · reasons · hashes\nexpiry · obligations"]
  D --> E["External enforcement\nMCP · A2A · API · target PDP/PEP"]
  E --> K["Acknowledgement / outcome\ncompensation · failure state"]
  A --> P["PROVE\nsource identity"]
  G --> P
  D --> P
  K --> P
  T["Telemetry inputs\nOpenTelemetry · OCSF · SIEM"] --> P
  P --> C["Claim Ledger · Proof Spine\nindependent attestation · conformance"]
```

The bands remain conceptually separate even when packaged together. Identity is not authority. Decision is not enforcement. Telemetry is not automatically sufficient evidence. Conformance is not product identity.

