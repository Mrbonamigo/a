# Node HTTP API

The Node is the policy decision point. Everything here is served by `aipc-node serve`.
The machine-readable contract is [`protocols/node/v2/openapi.yaml`](../../protocols/node/v2/openapi.yaml);
this page is the map: who may call what, and what comes back.

## Transport

- HTTPS when `AIPC_NODE_TLS_CERT_FILE` and `AIPC_NODE_TLS_KEY_FILE` are set. Plaintext is
  served only on a loopback address, unless `AIPC_NODE_TLS=disable-insecure` says otherwise.
- One request per connection. Headers up to 16 KiB and 64 fields, body up to 1 MiB,
  10 seconds for the whole request.
- Bodies are JSON, field names in camelCase. Errors are `{"error": "<message>"}`.

## Authentication

Every route except `GET /health` needs `Authorization: Bearer <token>`. A missing,
unknown or expired token gets `401`. A valid token without the role a route asks for
gets `403`.

Sessions are created on the Node's host, not over HTTP:

```sh
aipc-node session-create <principal> <token> <expires-epoch> <role> [<role> ...]
```

The Node stores only a hash of the token. Roles: `policy_admin`, `operator`, `auditor`,
`charter_authority`, `enforcement_gateway`, `agent`, `independent_verifier`.

## Status codes

| Code | Meaning |
|---|---|
| 200 / 201 / 202 | Done / stored / queued |
| 400 | Malformed HTTP or JSON |
| 401 | No valid session |
| 403 | Session lacks the role, or acts for a principal it is not |
| 404 | Unknown route or object |
| 409 | Conflict: replayed nonce, idempotency key reused with different content |
| 422 | Well-formed but refused: failing scenarios, unverifiable Charter, unknown policy |
| 500 | Node fault |

A `forbid` decision is not an error. It is a signed decision with status `201`.

## Policies

| Route | Roles | What it does |
|---|---|---|
| `POST /v2/compile/test` | policy_admin, operator, auditor | Compiles the source and runs the scenarios written in it. `200` with the scenario report, `422` with diagnostics if it does not compile. Stores nothing. |
| `POST /v2/compile/persist` | policy_admin, operator | Compiles and stores. A source whose own scenarios fail is refused with `422` and the report. |
| `POST /v2/decision-policies` | policy_admin, operator | Registers a compiled decision policy under its id and hash. |
| `GET /v2/policies/{fingerprint}` | auditor, policy_admin, charter_authority, operator | The stored compile result. |

The scenarios run on the evaluator that decides live requests. A policy that passes
`/v2/compile/test` behaves the same way under `/v2/decisions`.

## Authority

| Route | Roles | What it does |
|---|---|---|
| `POST /v2/charters` | charter_authority | Registers a signed Charter. `201` if it verifies against the trusted authority keys, `422` with the verification result if not. |
| `GET /v2/charters/{id}` | readers below, or the Charter's principal, owner or sponsor | The Charter. |
| `POST /v2/charters/{id}/revoke` | charter_authority, or the Charter's owner or sponsor | Revokes. The revocation's `issuerId` must be the caller. |
| `GET /v2/authority/graph` | auditor, policy_admin, charter_authority, operator | Delegation graph. |

## Decisions

| Route | Roles | What it does |
|---|---|---|
| `POST /v2/decisions` | enforcement_gateway, or agent for its own principal | Decides a request against a registered policy and a Charter. Returns `{decision, selfCheck}`. |
| `POST /v2/mcp/tool-calls` | enforcement_gateway | Decides an MCP `tools/call`. The gateway sends the tool exactly as `tools/list` returned it (`toolDefinition`); the Node derives the action `mcp.<server>.<tool>` and hashes the whole definition (RFC 8785 canonical JSON), so a description changed after review is a different tool. Returns `{outcome, action, resource, toolSchemaHash, decision, selfCheck}` with `outcome` one of `forward`, `await_approval`, `refuse`. |
| `GET /v2/decision-keys` | any session | Public keys and scheme needed to verify decision signatures, with `activeKeyIds`. |
| `POST /v2/enforcement/reference` | enforcement_gateway | Runs a decision through the reference enforcement coordinator. |

`decision` is the signed envelope: effect (`permit`, `forbid`, `defer`, `quarantine`),
reason codes, obligations, the policy hash and the request fingerprint. Budgets named by
the Charter are debited in the same transaction that stores the decision.

`selfCheck` is the engine's check of its own output, for instance that a permit has a
verifiable Charter and a matched rule. It is not a proof and not an independent
verification. To verify a decision independently, check its signature with the keys from
`/v2/decision-keys`.

Retries are safe: the same idempotency key with the same request returns the stored
decision; with a different request it is a `409`. For MCP calls the key is derived from
the principal and the gateway's `callId`.

A gateway forwards a tool call only on `forward`, and only after verifying the decision
itself: both signatures against the Node's public keys (configured out of band, never
fetched from the Node it is checking), effect `permit`, and action, principal, Charter,
call id, tool-definition hash and argument digest equal to the call it is about to make.
Anything else, including an unreachable Node, is a refusal. `apps/mcp-gateway` implements
that rule with `packages/node-client`'s verifier.

All hashes in a decision (`payloadSha256`, `toolSchemaHash`, the signed digest) are over
RFC 8785 canonical JSON, so any language can recompute them from the JSON it received.

## Evidence and claims

| Route | Roles | What it does |
|---|---|---|
| `POST /v2/evidence` | depends on `producerRole`; `producerId` must be the caller | Appends an evidence envelope to the ledger. |
| `POST /v2/evidence/collect` | independent_verifier, operator | Collects evidence for a decision. |
| `POST /v2/evidence/{id}/attest` | independent_verifier, never the evidence's own producer | Attests evidence. |
| `POST /v2/claims` | auditor, policy_admin | Registers a claim. |
| `POST /v2/claims/{id}/evaluate` | auditor, policy_admin | Evaluates a claim against the evidence. |
| `GET /v2/proof-bundles/{claimId}` | auditor, policy_admin, charter_authority, operator | Builds and verifies the bundle of evidence behind a claim. |

## Measurement

| Route | Roles | What it does |
|---|---|---|
| `GET /v2/measures/catalog` | auditor, policy_admin, charter_authority, operator | The measures the Node knows. |
| `POST /v2/telemetry` | auditor, policy_admin, operator, enforcement_gateway | Stores a telemetry event. |
| `POST /v2/measures/evaluate` | auditor, policy_admin, operator, enforcement_gateway | Evaluates measures over stored telemetry. |
| `GET /v2/measure-reports/{id}` | auditor, policy_admin, charter_authority, operator | A stored report. |
| `POST /v2/assurance-measure-bindings` | auditor, policy_admin | Binds an assurance statement to a measure. |

## Jobs

`POST /v2/jobs` queues a job and `POST /v2/jobs/run` runs the next one. Both need
policy_admin or operator.

## First call

With the stack from [`deploy/node`](../../deploy/node/README.md) running:

```sh
token=$(openssl rand -hex 32)
docker compose exec node aipc-node session-create alice "$token" "$(( $(date +%s) + 3600 ))" policy_admin

jq -n --rawfile source examples/v3/finance-agent.aipl \
  '{schemaVersion:"aipc.compile.v1", requestId:"first", locale:"en-US", sourceName:"finance-agent.aipl", source:$source}' \
| curl -fsS --cacert deploy/node/ca.crt -H "authorization: Bearer $token" \
    -H 'content-type: application/json' --data @- https://localhost:48721/v2/compile/test
```
