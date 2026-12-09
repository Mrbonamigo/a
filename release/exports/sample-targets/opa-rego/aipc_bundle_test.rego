package aipc.mcp_governance_standard

test_bundle_has_policy_metadata if {
  data.aipc_bundle.policyName == "mcp_governance_standard"
  data.aipc_bundle.policyVersion == "1.0.0"
}
