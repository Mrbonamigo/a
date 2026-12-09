# AIPC Compiler Target Matrix

AIPC now treats AIPL as the upstream source of truth and emits multiple review/enforcement targets.

| Target | Status | Claim boundary | Buyer value |
|---|---|---|---|
| `aipc-runtime-json` | Native implemented | AIPC-native | Runtime-neutral enforcement payload |
| `opa-rego` | Implemented | OPA-compatible bundle shape | Platform policy review and bridge enforcement |
| `cedar` | Review format | No official certification claim | Authorization-policy style mapping |
| `mcp-policy` | Implemented | AIPC/MCP gateway policy export | Tool-call mediation, risk, approval and audit mapping |
| `k8s-admission` | Implemented | Kubernetes admission bundle | Deployment-time fail-closed review |
| `microsoft-agt-style` | Neutral review format | No official Microsoft/AgentID compatibility claim | Strategic-buyer mapping without overclaiming |

Every export should include source hash, policy version, generatedAt, target version, limitations, and source maps when feasible.
