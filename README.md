# AIPC

Agent governance as code: policies written in AIPL decide what an AI agent may do, the Node
issues a signed decision for each action, and enforcement points act only on that decision.

One language, one IR, one evaluator. The Rust decision engine is the only place where a policy
is interpreted; the CLI, the Node, the Workbench and the scenarios written inside a policy file
all call it. See [AIPC_V3.md](AIPC_V3.md) for the audit of v2, what v3 changed and what is open,
and [docs/language/aipl-3.md](docs/language/aipl-3.md) for the language.

## Layout

| Path | What |
|---|---|
| `core/rust` | AIPL compiler, IR, crypto |
| `runtime/rust` | Decision engine (`aipc_decision::authorize`), analysis, enforcement |
| `authority/rust` | Charters, hybrid signatures (ECDSA P-384 + ML-DSA-65), key tool |
| `node/rust` | The Node: HTTP API over TLS, PostgreSQL system of record |
| `cli/rust` | `aipc-cli`: check, test, decide, witness, diff |
| `workbench/dotnet` | Native Workbench (Avalonia) |
| `packages/node-client`, `apps/mcp-gateway` | TypeScript clients of the Node |
| `examples/v3` | AIPL 3 examples with their scenarios |
| `release/governance` | How AIPC governs its own releases, in AIPL 3 |

## Try it

```sh
cargo build --workspace
cargo run -p aipc-cli -- test examples/v3/finance-agent.aipl      # scenarios in the file
cargo run -p aipc-cli -- witness examples/v3/finance-agent.aipl   # rules that never decide
cargo run -p aipc-cli -- diff before.aipl after.aipl              # what an edit changes
```

Tests: `cargo test --workspace` (the PostgreSQL store tests need a database, see
`scripts/ci/test-postgres.sh`), `npm ci && npm test` for the TypeScript clients, and
`dotnet build AIPC.slnx` for the Workbench. CI runs all three.

Signing a release: [docs/release/signing.md](docs/release/signing.md).

Calling the Node over HTTP: [docs/node/http-api.md](docs/node/http-api.md).
