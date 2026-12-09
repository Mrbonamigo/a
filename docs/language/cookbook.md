# AIPL cookbook

The cookbook is the four modules under `examples/v3/`. Each one is a different policy
problem, and each carries its own scenarios, so the file states what it permits and
refuses and the compiler checks that it still does.

| Example | Path | What it shows |
|---|---|---|
| Finance agent | `examples/v3/finance-agent.aipl` | Amount limits, dual approval as a typed requirement, constitutional rules a policy cannot loosen |
| MCP tool governance | `examples/v3/mcp-tool-governance.aipl` | `tool` and `data` inventory, glob targets over `mcp.<server>.<tool>`, schema pinning through `context` |
| Support agent with PII | `examples/v3/support-pii-agent.aipl` | Bulk export refused by the constitution, replies with personal data refused until redacted, unknown redaction status fails closed |
| Code agent in production | `examples/v3/code-agent-production.aipl` | Change control with approvals by role, no self-approval, a change freeze that beats any approval |

## Working with an example

```sh
cargo run -p aipc-cli -- check   examples/v3/finance-agent.aipl   # parse, type-check, inventory
cargo run -p aipc-cli -- test    examples/v3/finance-agent.aipl   # run the scenarios in the file
cargo run -p aipc-cli -- witness examples/v3/finance-agent.aipl   # rules that never decide
cargo run -p aipc-cli -- diff    before.aipl after.aipl           # what an edit changes
```

`test` fails when a scenario's expected effect differs from what the evaluator decides.
The evaluator is the one the Node uses for live requests, so a passing scenario is a
statement about production behaviour, not about a separate test interpreter.

`witness` and `diff` search with directed probes. A finding comes with a concrete
request that reproduces it. No finding means the search found nothing, which is weaker
than a proof that nothing exists.

The language reference is [`aipl-3.md`](aipl-3.md).

## Legacy AIPL 1 files

`examples/language-cookbook/` holds six AIPL 1 files from earlier releases. They are
kept as fixtures for the legacy parser and the migrator. They are not six policies: they
are one template with the names changed, and their `deny_untrusted_*` rule targets a
resource no request uses, so the refusal comes from the default deny. Do not use them as
a starting point; see `examples/language-cookbook/README.md`.
