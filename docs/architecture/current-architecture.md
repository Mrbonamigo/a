# AIPC v3 architecture

```text
AIPL 3 source (.aipl)
  │  aipl-syntax → aipl-compiler::v3 (types, inventory, scenarios)
  ▼
DecisionPolicy (IR, semantic hash)
  │
  ├─► aipc-cli: check · test · witness · diff         (no network, no database)
  │
  └─► aipc-node (HTTPS, PostgreSQL)
        POST /v2/compile/test | /v2/compile/persist   policy accepted only if its scenarios pass
        POST /v2/decisions | /v2/mcp/tool-calls       aipc_decision::authorize + budgets
              │                                        → signed DecisionEnvelope
              ▼                                          (ECDSA P-384 + ML-DSA-65)
        enforcement point (apps/mcp-gateway, aipc-enforcement)
              verifies the signature and the bindings itself, then acts
              ▼
        evidence ledger · attestations · claims · proof bundles · measures
```

## Invariants

- **One evaluator.** `aipc_decision::authorize` is the only interpreter of a policy. The CLI,
  the Node, in-file scenarios and the Workbench all call it, so a passing scenario describes
  production behaviour.
- **Fail closed.** Unknown facts (`when` conditions in Kleene logic), unverifiable Charters,
  an unreachable Node and an unverifiable decision all end in refusal.
- **Decisions are verifiable offline.** Every hash in a decision is over RFC 8785 canonical
  JSON and both signatures are required, so any party holding the public keys
  (`aipc-authority-keys` trust file) verifies a decision without trusting the transport.
- **Authority is signed.** Charters, delegation grants and revocations carry hybrid
  signatures from keys declared by the constitution; the Node holds only public keys for them.

## Components

| Crate / project | Role |
|---|---|
| `core/rust/aipl-*` | Lexer, parser, types, IR, AIPL 3 compiler, legacy migrator |
| `core/rust/aipc-crypto` | SHA-256, HMAC, canonical JSON, hybrid signatures (one implementation) |
| `runtime/rust/aipc-decision` | Evaluator, decision engine, signing, analysis (`witness`, `diff`) |
| `runtime/rust/aipc-enforcement` | Reference enforcement coordinator and adapters |
| `authority/rust/aipc-authority` | Charters, delegation, revocation, key tool |
| `evidence/rust`, `measurement/rust` | Evidence ledger, attestations, claims, measures |
| `node/rust/aipc-node(-core)` | HTTP API, TLS, PostgreSQL store, migrations in `database/postgresql` |
| `packages/node-client`, `apps/mcp-gateway` | TypeScript client, decision verifier, MCP gateway |
| `workbench/dotnet` | Avalonia Workbench (Studio runs AIPL 3 through the CLI) |
| `deploy/node` | Container image and compose stack |

The HTTP contract is [`docs/node/http-api.md`](../node/http-api.md); the language is
[`docs/language/aipl-3.md`](../language/aipl-3.md).
