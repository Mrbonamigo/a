export const platformOnboardingFlow = {
  persona: 'platform',
  label: 'Platform Engineering reviewer',
  route: ['command-center', 'policy-studio', 'plan-review', 'decision-explorer', 'registry', 'mcp-tools'],
  primaryGoal: 'Review validation, plan/apply boundaries, runtime decisions, rollback targets, drift state and integration contracts.',
  safeActions: ['run_validation', 'open_latest_plan', 'trace_decision'],
  hiddenInBuyerMode: ['apply_plan', 'suspend_agent', 'mutate_policy']
} as const;
