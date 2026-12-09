@id("aipc_1_allow_scoped_mcp_code_execution")
permit(
  principal,
  action in [Action::"mcp_code_execution"],
  resource in [Resource::"mcp.code_exec"]
)
when {
  context.risk_level <= "medium" &&
  context.approval_present == true &&
  context.audit_level in ["standard", "full"]
};

@id("aipc_2_deny_untrusted_mcp_code_execution")
forbid(
  principal,
  action in [Action::"mcp_code_execution"],
  resource in [Resource::"untrusted_gateway"]
)
when {
  context.audit_level in ["standard", "full"]
};
