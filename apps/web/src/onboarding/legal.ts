export const legalOnboardingFlow = {
  persona: 'legal',
  label: 'Legal / Compliance reviewer',
  route: ['command-center', 'compliance-matrix', 'decision-explorer', 'evidence-room', 'registry'],
  primaryGoal: 'Review evidence mappings, limitation notes, redaction posture and buyer/legal packets without treating technical evidence as legal certification.',
  safeActions: ['open_compliance_matrix', 'inspect_redaction_profile', 'export_legal_packet'],
  hiddenInBuyerMode: ['internal_security_notes', 'unredacted_payloads', 'private_ledger_material']
} as const;
