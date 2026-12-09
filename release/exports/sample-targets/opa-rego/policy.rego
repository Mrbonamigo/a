package aipc.policy.mcp_governance_standard

default allow := false
default deny := true

risk_rank := {"low": 0, "medium": 1, "high": 2, "critical": 3}

allow if {
  matched_allow["mcp_governance_standard.allow_scoped_mcp_code_execution.1"]
}

deny if {
  matched_deny["mcp_governance_standard.deny_untrusted_mcp_code_execution.2"]
}

decision := {
  "allow": allow,
  "deny": deny,
  "matched_allow": [id | matched_allow[id]],
  "matched_deny": [id | matched_deny[id]],
  "policy": "mcp_governance_standard",
  "version": "1.0.0"
}

matched_allow["mcp_governance_standard.allow_scoped_mcp_code_execution.1"] if {
  input.action in ["mcp_code_execution"]
  input.resource in ["mcp.code_exec"]
  input.context.server_trust == "approved"
  risk_rank[input.context.risk_level] <= 1
  input.approvals["dual"] == true
  input.audit.level in ["full", "full"]
  risk_rank[input.context.risk_level] <= 1
}

matched_deny["mcp_governance_standard.deny_untrusted_mcp_code_execution.2"] if {
  input.action in ["mcp_code_execution"]
  input.resource in ["untrusted_gateway"]
  input.context.server_trust != "approved"
  input.audit.level in ["full", "full"]
}
