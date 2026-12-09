# AIPC in 20 minutes

## 1. Category

AIPC is Policy-to-Proof Infrastructure and a compiler for agentic authority. Its core question is not merely “allow or deny?” It is: who may act, for what purpose, within which limits and duration, under which approvals and obligations, what was actually enforced, and what can be proved afterward?

## 2. AUTHOR

AIPL separates a readable Author Form from a Lossless CST, Typed Semantic AST, Canonical Form, and Governance IR. These layers preserve comments and incomplete source, close semantic types, create stable semantic identity, and allow portable target-independent interchange. UI and target adapters do not own semantics.

## 3. Authority

The hierarchy is Constitution -> Charter -> Policy -> Exception -> Decision -> Attestation. Constitution defines invariants. Charter binds principal, owner, sponsor, purpose, capabilities, prohibitions, budgets, delegation, validity, and revocation. Policies restrict. Exceptions remain narrow and temporary. Delegation cannot amplify the delegator's effective authority.

## 4. GOVERN

Authority moves through observe, simulate, plan, review/approve, apply, selective enforce, enforce, drift, and rollback. Prediction, authorization, mutation, continuing agreement, and recovery are separate control questions. The same discipline governs consequential changes to AIPC itself.

## 5. Runtime and enforcement

Node emits typed signed decisions with effect, reason codes, policy/Charter/tool-schema/payload hashes, nonce, idempotency, issue/expiry time, signer, and obligations. A correct decision is not proof that the external action was correctly applied. Enforcement acknowledgements and compensation outcomes remain separate.

## 6. PROVE

Evidence has type, source, scope, freshness, integrity, provenance, and limitation. Critical claims can require independent compatible attestations. Claim Ledger evaluates requirements and records gaps. Proof Spine links a reviewer from claim to source policy and observed outcome and back without losing source identity. UNKNOWN and UNPROVEN are safety states, not incomplete UI polish.

## 7. Conformance

Independent implementations are tested as external black boxes over public contracts. Profiles and corpora bound the claim. Results include build, environment, date, expiry, signature, and limitations. Passing a profile does not grant product identity, certification, or universal compatibility.

## 8. Products

- **Reference Workbench:** privileged native workstation for authoring, graph, change, scenarios, decisions, Proof Spine, assurance, incidents, deployment, and conformance.
- **AIPC Node:** headless Rust authority, runtime, persistence, evidence, jobs, and APIs; PostgreSQL is authoritative.
- **Observatory:** reduced read-only operational/browser surface with no privileged connector or secret in the browser.
- **Canon:** bilingual, versioned institutional memory and normative reference.

## 9. Ecosystem

OIDC and SPIFFE provide identity inputs. AuthZEN, OPA, Cedar, and OpenFGA are authorization standards/engines that may be targets or integrations. MCP and A2A are governed protocol edges. OpenTelemetry and OCSF are telemetry outputs. NIST and OWASP provide risk and security context. None is silently absorbed into AIPC.

## 10. Distribution and value

Standard-facing meaning and compatibility may need independent inspection: AIPL/Governance IR subsets, protocols, reason codes, conformance profiles/corpus, verifier, and clean-room examples. Reference code can reduce adoption friction. Commercial value remains in operating the system reliably: Workbench, production Node, advanced assurance, investigation, connectors, deployment, HA, custody, recovery, release discipline, UX, and support.

## 11. Limitations

R001 proves a local/reference Windows x64 edition in its stated scope. It does not claim universal production readiness, external certification, legal compliance, independent penetration testing, external endorsement, live validation of every integration, or current market valuation.

## 12. The evaluation question

Do not ask a reviewer to accept the entire product thesis. Ask them to attack one narrow claim: for example, whether an MCP tool call can remain bound to identity, purpose, tool schema, payload, decision, enforcement acknowledgement, and independently reviewable evidence without turning AIPC into the MCP protocol or identity provider.

