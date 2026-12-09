export const cisoOnboardingFlow = {
  persona: 'ciso',
  label: 'CISO / Security reviewer',
  route: ['command-center', 'agent-graph', 'mcp-tools', 'blast-radius', 'test-lab', 'evidence-room'],
  primaryGoal: 'Review agent risk, MCP tool-call decisions, fail-closed posture and buyer-safe evidence without exposing raw prompts or secrets.',
  safeActions: ['inspect_graph', 'simulate_mcp_tool_call', 'export_ciso_packet'],
  hiddenInBuyerMode: ['raw_prompt_body', 'secrets', 'full_runtime_payload']
} as const;
