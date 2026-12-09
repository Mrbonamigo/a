# AIPC Guided Onboarding as Product

Generated: 2026-05-31T00:00:00.000Z
Policy: mcp_tool_governance
Mode: buyer-safe

## Purpose
This guide turns onboarding into a product surface: role-specific review paths, screen explanations, safe demo actions, reset/replay behavior and buyer-safe export boundaries.

## Persona flows
- **CISO / Security reviewer**: Understand agent permissions, risky tool calls, fail-closed behavior, attack simulations and buyer-safe evidence without opening raw payloads.
  - Route: command-center → agent-graph → mcp-tools → blast-radius → test-lab → evidence-room
  - Completion: Reviewer opened each screen in the route.; Reviewer ran at least one safe demo action.; Reviewer exported one persona packet or evidence bundle.; Reviewer acknowledged limitations and buyer-specific integration boundaries.
- **Platform Engineering reviewer**: Understand how AIPL changes move through validation, plan, apply, runtime decisions, drift detection, registry state and integration contracts.
  - Route: command-center → policy-studio → plan-review → decision-explorer → registry → mcp-tools
  - Completion: Reviewer opened each screen in the route.; Reviewer ran at least one safe demo action.; Reviewer exported one persona packet or evidence bundle.; Reviewer acknowledged limitations and buyer-specific integration boundaries.
- **Legal / Compliance reviewer**: Understand how AIPC separates technical evidence, compliance mappings, limitation notes and redacted buyer exports.
  - Route: command-center → compliance-matrix → decision-explorer → evidence-room → registry
  - Completion: Reviewer opened each screen in the route.; Reviewer ran at least one safe demo action.; Reviewer exported one persona packet or evidence bundle.; Reviewer acknowledged limitations and buyer-specific integration boundaries.
- **Buyer diligence viewer**: Review the asset independently through guided screens, proof artifacts, demos and known limitations without relying on founder narration.
  - Route: command-center → evidence-room → agent-graph → blast-radius → compliance-matrix → test-lab
  - Completion: Reviewer opened each screen in the route.; Reviewer ran at least one safe demo action.; Reviewer exported one persona packet or evidence bundle.; Reviewer acknowledged limitations and buyer-specific integration boundaries.

## Buyer safety
- Mutation actions hidden: true
- Raw prompts hidden: true
- Secrets hidden: true
- Raw payloads hidden: true
- Default export redaction profile: buyer_safe

## Replay
- Restart route: /command-center?onboarding=restart
- Reset key: aipc:onboarding:v2:reset

## Readiness
- Status: ready
- Persona flows: 4
- Covered screens: 11
- Buyer-safe actions: 57
