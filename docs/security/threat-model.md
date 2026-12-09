# AIPC Threat Model

| Threat | Surface | Control | Residual risk | Evidence |
|---|---|---|---|---|
| Prompt injection triggers dangerous tool call | MCP gateway / runtime PDP | Tool risk classifier, approval middleware, deny-by-default fail mode | Unknown model behavior can still request unsafe actions; policy blocks execution when integrated. | mcp-governance-report.json |
| Buyer packet leaks raw sensitive trace data | Evidence Room export | Buyer privacy view and redaction profile | Operator must review packet before external sharing. | buyer-summary-packet.md |
| Policy changed outside approved state flow | Registry/state backend | Plan hash, apply lock, drift report and ledger event | Remote PDP integrations must report loaded artifact hash. | drift-report.json |
| Unauthorized production apply | CLI/API apply endpoint | RBAC role separation and production approval metadata | External identity binding is operator-managed. | rbac-matrix.json |
| Tampered audit/evidence chain | Accountability ledger storage | Hash chain, signed events, Merkle checkpoints and WORM storage path | Local demo storage is not equivalent to independent notarization. | merkle-checkpoint.json |
| Policy-specific tool/data blast radius for mcp_tool_governance@1.0.0 | 1 agents / 3 tools | Agent Permission Graph and Blast Radius simulation | Scoring is explainable but scenario-bound, not a full adversarial proof. | blast-radius-report.md |
