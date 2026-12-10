# AIPC v3

AIPC v3 starts from the AIPC v2 Reference Edition R001 source (first commit on this branch is
the unmodified import, minus generated outputs) and targets the 2027-01-16 launch. This file
records what the v2 audit found, what v3 changed, and what is still open. Every fix below has a
regression test.

## Thesis

One language, one IR, one evaluator. In v2 the same policy could mean different things
depending on which of four code paths read it: the TypeScript runtime, the Rust decision engine,
the Rust semantic analyzer (which produced the "witnesses" and "counterexamples"), and a
line-based AIPL 2 module parser. Verification artifacts described a model that was not the one
deployed. v3 makes the Rust decision engine's evaluator the single source of truth: the Node,
the CLI (`aipc-cli test`, `aipc-cli decide`) and in-language scenarios all call
`aipc_decision::authorize`.

## Audit of v2: findings

Severity: **critical** lets an action run that the policy author meant to block;
**high** breaks integrity or availability of the system of record; **medium** wrong or fragile
behaviour; **debt** slows every future change.

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | critical | AIPL 2 module syntax lowered `require approval` to an audit label: the action was **permitted with no approval**. | Fixed: approval makes the rule `defer`; a bare `require approval` (no approver) is a compile error. |
| 2 | critical | Runtime lowered `max_risk(level)` to an audit label and never checked it: a critical-risk request passed a `max_risk("medium")` rule. The v2 test suite asserted this permit. | Fixed: precondition `context.risk_level <= level`; test corrected. |
| 3 | critical | Constitutional `require X for A` created a standalone **permit** for A: a requirement granted the action it was meant to constrain. | Fixed: requirements only constrain permits that exist. |
| 4 | high | Every other `require <word>` (e.g. `incident_id`, `independent_review`) was an unchecked audit label. | Fixed: evidence precondition on `context.evidence`. |
| 5 | high | The decision runtime refused every rule with a `when` condition, so conditions parsed by the migrator could never be enforced, and actions/resources matched only by exact string. | Fixed: condition evaluator, glob patterns. |
| 6 | high | Policy source fingerprint (unique key of the policy system of record) was FNV-1a/64, which is not collision resistant. | Fixed: `sha256:`; schema accepts both prefixes for stored v2 rows. |
| 7 | high | `ReplayGuard` kept every nonce forever (unbounded memory in a long-running enforcer). | Fixed: retention bounded by envelope TTL + skew. |
| 8 | medium | Enforcement accepted envelopes "issued" in the future or with a validity window beyond the protocol maximum (only exploitable with the key, but the check is free). | Fixed. |
| 9 | medium | Trailing comments leaked into action names (`permit read # note` permitted `"read # note"`). | Fixed in AIPL 2; AIPL 3 has a real lexer. |
| 10 | medium | Rule combining was "first forbid, else first match": obligations and approval roles of other matching rules were silently dropped. | Fixed: deny-overrides over all applicable rules, unioned obligations/roles. |
| 11 | medium | The canonical AIPL 2 example (`examples/v2/e04/governance-core.aipl`) does not compile through the IR compiler: two incompatible "AIPL 2" syntaxes coexist. | Superseded by AIPL 3; AIPL 2 kept for compatibility. |
| 12 | medium | TS runtime orders arbitrary strings with `localeCompare` (locale-dependent policy results). | **Closed by removal** (owner decision 2026-12-09): the TypeScript engine is gone. The Rust evaluator refuses unordered string comparisons. |
| 13 | high | The Node talked to PostgreSQL by spawning a `psql` process per query (≈7 spawns per decision, ~30 ms each), parsing pipe-delimited text output; the nonce check ran outside the insert transaction; no TLS option. | **Fixed.** Native wire-protocol client with a bounded pool (`AIPC_DB_POOL_SIZE`), verified TLS by default off loopback (`AIPC_DB_SSLMODE`, `AIPC_DB_SSLROOTCERT`, hybrid post-quantum key exchange preferred when the server offers it), decision write in one parameterized transaction with races decided by the unique constraints. Integration tests run on a real PostgreSQL in CI. Remaining: other statements still go through the hex-literal script path (safe, not yet parameterized). Budget debit and decision insert are one transaction (a failed write costs no budget, a replay is not charged twice, concurrent decisions never exceed the limit). |
| 14 | high | The Node HTTP server was hand-written HTTP/1.1 with a lenient header parser, thread per connection, no TLS. | **Mostly fixed.** TLS on the listener (rustls, TLS 1.2/1.3, `AIPC_NODE_TLS_CERT_FILE`/`AIPC_NODE_TLS_KEY_FILE`); plaintext is served only on loopback unless `AIPC_NODE_TLS=disable-insecure`. Request heads are parsed by `httparse`; ambiguous framing (space before colon, folding, conflicting/signed `Content-Length`, any `Transfer-Encoding`, non-origin targets) is refused, with tests. Still by design: one request per connection, thread per connection with a hard cap. An async stack (keep-alive, HTTP/2) is a throughput upgrade, not a security gap, and is deferred until measured need. |
| 15 | debt | `package-lock.json` resolved every package from a private Artifactory mirror, so `npm ci` failed outside the original build machine. | Fixed: repointed to registry.npmjs.org. |
| 16 | debt | `AIPC.slnx` referenced `workbench/dotnet/*` (the native Avalonia Workbench of stages E15–E19) but that source was not in the v2 zip. | Source imported from the owner (bin/obj excluded); all 15 projects in `AIPC.slnx`; CI builds it and runs its tests. |
| 17 | debt | `DecisionCorrectnessProof` / `EnforcementCorrectnessProof` were boolean checklists computed by the code they "proved", two of the booleans (`effectDerived`, `hashesBound`) were the constant `true`, and "100/100 release-ready" scores are produced by scripts that read committed JSON artifacts. | **Naming fixed.** The types are `DecisionSelfCheck` / `EnforcementSelfCheck` (schemas `aipc.decision-self-check.v3`, `aipc.enforcement-self-check.v3`), the API field is `selfCheck`, the verdict field is `consistent`, the constant booleans are gone, the column is renamed by migration 008, and the doc comments say what a self-check is not. Independent verification stays the decision signature and the evidence plane. Still open: the v2 stage-gate scripts under `tools/runtime` and `00_PROJECT_CONTROL` (not run in CI) and model checking of the decision protocol, post-launch. |
| 18 | debt | Licensing was inconsistent: Cargo said Apache-2.0, `package.json` said UNLICENSED. | License fields removed from all manifests while the license is decided with legal counsel; the repository `LICENSE.md` (Apache-2.0) is untouched. |
| 19 | debt | Some TS tests rewrite tracked files under `release/` on every run. | **Closed by removal**: those tests and the generators they exercised are gone. |
| 20 | high | Decision envelopes are authenticated with HMAC-SHA256 under one shared key (`AIPC_DECISION_SIGNING_KEY`, scheme `hmac-sha256-v1`), while Charters use hybrid ECDSA-P384 + ML-DSA-65 and attestations explicitly reject HMAC. Whoever can verify a decision can forge one, and a decision is not attributable to the Node by a third party (auditor, external gateway). | **Fixed.** New scheme `hybrid-ecdsa-p384-ml-dsa-65-v1`: the Node signs with a hybrid key bundle (`AIPC_DECISION_KEY_FILE`, same format as `aipc-authority-keys keygen`), enforcement verifies with public keys only, `/v2/decision-keys` publishes them for auditors. A verifier accepts exactly one scheme, so there is no downgrade to the MAC. `hmac-sha256-v1` remains as the fallback when no bundle is configured (startup warning) and stays byte-identical for v2. Rotation: `aipc-authority-keys rotate <current-secret> <new-key-id> <new-secret-out> <trust-file>` creates the successor and keeps the old public keys in the trust file; the Node loads that file through `AIPC_DECISION_TRUST_FILE`, signs with the new key, still verifies and publishes the previous ones, and refuses to start with a trust file that does not list its active key. `retire <trust-file> <key-id>` removes a key (compromise, or end of retention) and refuses to remove the last key of an issuer. Deployment order: trust file to every verifier, then the new secret to signers, then destroy the old secret. Rotation takes effect on Node restart; there is no validity window per key yet, so a retired key stops verifying history too. |
| 21 | debt | The six `examples/language-cookbook/*-standard.aipl` files are one template with names swapped (same two rules, same metadata), and their `deny_untrusted_*` rule targets a resource called `untrusted_gateway`, so it never matches a real request; the behaviour comes from the default deny. They read as six standards and are one. | **Closed.** `docs/language/cookbook.md` now documents the four v3 modules and how to run their scenarios; the v1 files stay only as fixtures for the legacy parser and migrator, with a README that says so. |
| 22 | design | AIPL 3 has no inventory declarations (`ai_system`, `agent`, `tool`, `data_source`, `approval_workflow`, `regulatory_profile` of AIPL v1). v1 parsed them but the decision path never used them. | **Fixed** (owner decision 2026-12-09: checked declarations). `tool` and `data` declarations in AIPL 3: enabling rules and Charter capabilities outside the inventory do not compile, dangerous tools need approval and full audit, and the declared classification is authoritative at decision time. `agent`, `approval_workflow` and `regulatory_profile` of v1 are not ported: agents are Charters, approvals are requirements, and regulatory mapping belongs to the assurance layer. |
| 23 | high | The release self-governance source (`release/governance/aipc-self-governance.aipl`, AIPL 2) decided on labels the caller chose, not on the request. Skipping a ring was refused only if the caller asked for the action `skipped_update_ring`; the same jump requested as `promote_canary_to_stable` with `fromRing: dev` was permitted, because v2 rules could not read the payload. `require semantic_diff for compiler_amendment` did not check `semanticDiff` either, and break-glass expiry was only the Charter's, not the request's. | **Fixed.** Ported to AIPL 3 with verbs as actions (`release.promote`, `release.amend_compiler`, …) and conditions on the payload: one ring at a time (a promotion that does not name its rings is refused), reviewer different from author, redacted exports, break-glass bound to an incident and to an expiry inside a deadline. 21 scenarios live in the file and gate loading; `aipc-self-governance` evaluates 19 signed-Charter checks including the bypass above. **Owner item:** the v2 release keys were not recovered, so the stale v2 signature files were removed and v3 uses new key ids (`aipc-release-v3-1`, `aipc-independent-v3-1`). The owner runs `scripts/release/sign-release.ps1` once on their machine (see `docs/release/signing.md`); CI then verifies the committed signature and re-hashes every signed file, which `verify` did not do before (a valid signature over a list of hashes was accepted without looking at the files). |
| 24 | high | (External review, 2026-12-10.) MCP pinning hashed only `inputSchema`. The gateway dropped `tool.description`, and the Node had no field for it, so a server could rewrite a tool's description after review (tool poisoning, where the injection usually lives) and `tool_schema_pinned` stayed `true`. | **Fixed.** The gateway sends the tool exactly as `tools/list` returns it (`toolDefinition`); `toolSchemaHash` is `sha256:` over its RFC 8785 canonical JSON, so description, title, annotations and any future field are covered. `toolDefinition.name` must be the tool called. A `transform` decision no longer maps to `forward` (the gateway cannot apply it). |
| 25 | high | (External review, 2026-12-10.) The MCP gateway acted on `outcome: forward` without verifying the decision: no signature check, no check that the signed effect, principal, tool definition and arguments were those of the call. A TLS terminator or compromised edge could turn a refusal into a forward. | **Fixed.** `packages/node-client` verifies the hybrid signature (ECDSA P-384 via `node:crypto`, ML-DSA-65 via `@noble/post-quantum` pinned to 0.7.1) against a trust store configured out of band (`decisionTrust`, required), then `checkDecisionForForward` requires a permit bound to this action, principal, Charter, call id, tool-definition hash and argument digest, unexpired. To make cross-language verification possible every decision hash (envelope digest, payload, context, fingerprints, policy hash) is now RFC 8785 canonical JSON (`aipc_crypto::canonical_json`), shared vectors in `tests/canonical-vectors.json`, and a Rust-signed fixture (`tests/fixtures/mcp-decision.json`) verified by both languages. Scheme ids bumped to `hybrid-ecdsa-p384-ml-dsa-65-v2` / `hmac-sha256-jcs-v2`: decisions signed before this change do not verify. The HMAC scheme cannot be verified by a gateway without the shared key, so a gateway in front of an HMAC Node refuses every forward. |
| 26 | medium | (External review.) Only `detached_signing_message` refused `\n`/`\r`. Charter, delegation grant, revocation, evidence attestation and ledger checkpoint messages, and the .NET `BuildSigningMessage`, framed fields with line breaks unchecked, so `a="x\nb=y"` and `a="x", b="y"` could sign the same bytes. Exploiting it needs a trusted issuer to sign a crafted id, but it is a canonicalization flaw in every signed artifact. | **Fixed.** All Rust messages are built by `aipc_crypto::hybrid::signing_message`, which refuses a line break in the domain, any name or any value; signing fails and verification returns false. .NET throws in `BuildSigningMessage` and `VerifyEnvelope` returns false. Byte layout of valid messages is unchanged, so existing signatures still verify. |
| 27 | debt | (External review.) `aipc-authority/src/signing.rs` and `aipc-evidence/src/signing.rs` each carried their own ECDSA P-384, ML-DSA-65, hex codec and a hand-written `unsafe { write_volatile }` zeroization. | **Fixed.** One implementation in `aipc_crypto::hybrid` (keys, signing, verification, public-key validation, framing) and `aipc_crypto::{hex_encode, hex_decode}`; zeroization uses the `zeroize` crate. No `unsafe` left in the crypto crates; the two modules shrank by 313 lines. |
| 28 | medium | (External review.) .NET `PqcCrypto.VerifyEnvelope` took `expectedIssuerId` as optional. Its message carries no issuer, so with `null` and a `CombineTrustStores` store, ML-DSA from one issuer and SLH-DSA from another satisfied the AND together. Every current caller passed an issuer. | **Fixed.** The issuer is required (empty is refused) and every key must belong to it. The difference with the Rust layout (`payloadSha256=` without `issuerId=` against `contentSha256=` with it) is documented on `BuildSigningMessage` as a boundary: they sign different artifacts. `Aipc.Crypto.Pqc.Tests` (Rust/.NET ML-DSA interop, envelope AND logic, the mixed-issuer case) now runs in CI; it was not built by any job before. |
| 29 | debt | (External review.) Hygiene: `UPGRADE_A1_ACCOUNTABILITY_LEDGER.md`, `docs/architecture/current-architecture.md`, `demos/*` and `docs/aipl-v1.md` described deleted TypeScript packages and npm scripts; `examples/mcp*` were inputs of the removed TS gateway; `e12_evidence_generator` and three conformance descriptors hard-coded `G:\AIPC v2\AIPC`; `aipc-node/src/main.rs` was one 4,290-line file; versions said `0.2.0`. | **Fixed.** Zombie docs and examples removed, the architecture page rewritten for v3, the v1 language page marked legacy and pointed at the Rust CLI; the generator requires the repository root as an argument and descriptors use repo-relative paths (the PowerShell generators too); `main.rs` split into `backend`, `http`, `mcp`, `decisions`, `evidence` and `tests` modules (main is now ~890 lines); workspace and npm version `3.0.0-rc.1`, and the Node banner and LSP read it from the package. |
| 30 | debt | (External review.) `aipc-node-core` builds most statements as SQL text with values as `convert_from(decode('<hex>','hex'),'UTF8')`, run through the simple-query protocol. | **Not changed, on purpose.** It is not an injection risk: every value is hex inside a quoted literal and identifiers are whitelisted. The hot path (`persist_decision`, budgets) already uses native parameterized statements in one transaction. The other ~110 call sites return text parsed in the psql `-t -A` format, and ten of them are multi-statement scripts (`BEGIN; …; COMMIT;`) that the extended protocol cannot send as one statement. Moving them to typed parameterized queries is a rewrite of the store layer with no security gain, so it is scheduled after launch. |

## What v3 adds

- **AIPL 3** (`docs/language/aipl-3.md`): pragma `aipl 3;`, glob targets, `when` conditions with
  Kleene three-valued logic and fail-closed error handling, typed requirements with checkable
  meaning, constitutional rules merged into every policy, charters as ceilings, positioned
  diagnostics with recovery, bounded nesting.
- **Scenarios in the policy file**, executed against the production evaluator:
  `aipc-cli test examples/v3/finance-agent.aipl`. `aipc-cli decide <file> <request.json>`
  explains a single verdict (matched rules, reason codes, obligations).
- **Decision engine**: condition evaluation over `principal.*` (signed Charter attributes),
  `resource.*`, `context.*`, `payload.*`; quarantine as a runtime outcome; envelopes bind the
  asserted context (`contextSha256`) and list matched rules. New fields are omitted when empty,
  so v2 envelopes, signatures and Charter digests stay byte-identical (wire compatible, protocol
  string unchanged).
- **CI** (`.github/workflows/ci.yml`): rustfmt, build, tests, AIPL 3 example scenarios, TS suite.

## Plan to 2027-01-16

1. ~~Replace the `psql` subprocess layer with a pooled native PostgreSQL client, decision write
   path in one transaction (finding 13).~~ Done; `psql` is no longer needed at runtime
   (`pg_dump`/`pg_restore` only for `backup-verify`).
2. ~~Node API: TLS and a maintained request parser (finding 14).~~ Done; async stack deferred until measured need.
3. AIPL 3 in the Node: done for compile and decision (`/v2/compile/persist` refuses a policy
   whose scenarios fail, `/v2/compile/test` runs them on demand, `/v2/decisions` evaluates
   conditions; covered by an HTTP end-to-end test on the finance example). Still open: MCP
   gateway client in TypeScript. The Node side exists: `POST /v2/mcp/tool-calls` turns an MCP
   `tools/call` into a decision (action naming, schema hash and the "schema is the reviewed
   one" fact are computed by the Node, not asserted by the gateway). Self-governance is ported
   (finding 23). The
   Workbench Studio opens on an AIPL 3 example, runs scenarios, witnesses and the diff of the
   current edit against a baseline, and shows compile errors, failing scenarios and dead rules
   as content instead of a tool failure (checked in CI against the real CLI).
3b. ~~Asymmetric hybrid signatures on decision envelopes (finding 20).~~ Done.
4. ~~Make the semantic analyzer (witnesses, counterexamples, diff) run on `DecisionPolicy` and
   the shared evaluator instead of its own model.~~ Done for AIPL 3: `aipc_decision::analysis`
   builds concrete requests from each rule (one that satisfies it, plus the neighbours of every
   threshold and set it mentions) and asks `authorize` what happens. `witness` reports rules
   that never decide and which rule shadows them; `diff` replays the probes of both versions
   and classifies each change as widened, narrowed or obligations changed. Every reported item
   is a replayable request, not a claim about a model. The analysis is a search, not a proof:
   it finds differences at the boundaries the two versions mention, and silence does not prove
   equivalence. The legacy `aipl-analyzer` (own `SemanticProgram` model) still serves
   pre-AIPL 3 sources only.
5. ~~Decide the fate of the TypeScript engine.~~ **Done (owner decisions 2026-12-09).**
   TypeScript is a client of the Rust Node. Removed: the TypeScript AIPL v1 compiler, PDP and
   runtime, and everything that only worked on top of them (control-plane API, web command
   center, TS CLI, exporters, report generators, demo scripts, Docker files; about 26k lines,
   all in git history before this change). What TypeScript is now: `packages/node-client`
   (typed client, https required off loopback) and `apps/mcp-gateway/src/node-gateway.ts`
   (forwards a tool call only on the Node's `forward`, fails closed otherwise).
   Documentation and generated reports that described those surfaces were removed too
   (feature guides, manuals, PACK status files, sample exports, final-gate and hygiene
   reports). Kept: `docs/language`, `docs/architecture`, `docs/release-r001`, `release/canon`,
   `release/installer`, `release/governance`. Business material that came in the v2
   archive (buyer room, valuation, competitive analysis, `internal/`) was removed from the
   tree on the owner's decision; it does not belong in the product repository. It is still
   reachable in the git history, which has not been rewritten.
   `deploy/node` has the container image and a compose file for
   the Rust Node with PostgreSQL (TLS on both hops, unprivileged user, no default passwords),
   started and exercised by CI.
6. Owner items: final license (18), re-signing the release governance artifacts for v3 (23).
