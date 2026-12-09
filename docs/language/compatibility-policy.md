# AIPL Compatibility Policy

## Stable in v1.0

The following are stable: top-level `policy`, rule fields, condition functions, requirement functions, and agentic block kinds listed in the AIPL spec.

## Additive fields

Agentic blocks accept additional scalar, array, and nested object fields. Additive fields are compatible when they do not change existing semantics.

## Experimental surfaces

Target emitters for third-party formats can be integration-ready without claiming official compatibility. Microsoft-style/AgentID-style mappings must stay neutral until formal validation exists.

## Migration

Breaking changes require:

1. migration guide,
2. linter warning period,
3. formatter support,
4. explicit compatibility note in buyer docs.
