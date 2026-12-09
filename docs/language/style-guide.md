# AIPL Style Guide v1.0

## Naming

- Use lowercase snake case for policy names and rule names.
- Use stable dotted names for external tools when helpful, such as `mcp.code_exec`.
- Prefer buyer-readable rule names: `deny_code_execution_without_approval` beats `rule_17`.

## Required metadata

Every serious policy should include:

- `schema_version = "aipl.v1"`
- semver-like `version`
- `default = "deny"` unless a controlled exception exists
- owner/accountability metadata on agentic blocks
- reason and tags on rules
- evidence policy and approval workflow blocks

## High-risk allow rules

High-risk allow rules should usually include:

```aipl
require = [approval("dual"), audit("full"), max_risk("medium")]
```

Adjust by context, but never leave high-risk actions as bare allows.

## Formatter behavior

The formatter sorts agentic blocks by canonical primitive order and then by name. Rules are sorted by rule name. This makes diffs deterministic for buyer review.
