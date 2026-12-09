# Battlecard: OPA/Rego/Cedar-only policy stacks

**Classification:** private/data-room only

## Acknowledge strengths
- General policy engines and authorization languages are mature, respected, and can be deeply embedded.
- Buyers may already have internal teams familiar with Rego, Cedar-style authorization, or policy-as-code patterns.

## AIPC differentiation
- AIPC does not need to fight policy engines head-on; it can compile into them while owning agent-native governance intent.
- AIPL includes agent, tool, data source, approval, evidence, memory, deployment, regulatory profile, and rule primitives.
- Source maps connect emitted target rules back to buyer-readable AIPL intent.

## Acquisition logic
- A policy-engine buyer could use AIPC to enter the agent-governance category with a language and review room already packaged.
- A security/runtime buyer could use AIPC as the agent-native layer above existing authorization engines.

## Buyer proof path
- docs/language/grammar.ebnf
- docs/interop/target-matrix.md
- release/exports/sample-targets/target-registry.json

## Do not say publicly
- Do not say AIPC replaces all policy engines.
- Do not overclaim official compatibility with named ecosystems.
- Do not treat export adapters as certified integrations.

## Caveats
- Target semantics must be reviewed when binding to a specific buyer runtime.
