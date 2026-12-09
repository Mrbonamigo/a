export const buyerOnboardingFlow = {
  persona: 'buyer',
  label: 'Buyer diligence viewer',
  route: ['command-center', 'evidence-room', 'agent-graph', 'blast-radius', 'compliance-matrix', 'test-lab'],
  primaryGoal: 'Review the product independently through guided screens, proof artifacts, demo scripts and known limitations.',
  safeActions: ['open_buyer_room', 'export_buyer_packet', 'acknowledge_limitations'],
  hiddenInBuyerMode: ['mutation_actions', 'raw_prompts', 'secrets', 'raw_payloads']
} as const;
