# D01 - Founder Study Edition

Status: private. Purpose: enable the founder to direct, judge, and explain AIPC without reading source code or memorizing implementation details.

Use this as a working session: read the frame, resolve the scenario, answer the founder check before revealing it, then inspect the canonical anchors only where the reasoning breaks.

## Stable explanation ladder

- **30 seconds:** AIPC controls what autonomous systems may do, governs how that authority changes, and preserves verifiable proof of consequential decisions.
- **5 minutes:** Explain AUTHOR -> GOVERN -> PROVE, one identity-to-authority example, and why decision proof differs from enforcement proof.
- **20 minutes:** Add the AIPL semantic pipeline, authority hierarchy, change lifecycle, evidence requirements, conformance boundary, self-governance, ecosystem integrations, commercial boundary, and current limitations.

## 1. Authority governance before AIPC

Authority governance determines who or what may act, for which purpose, within which scope, budget, duration, obligations, approvals, revocation path, evidence requirements, and redress behavior.

**Operational reason:** A credential proves or represents identity and access context, but it does not by itself encode a complete purpose-bound institutional grant for an autonomous action.

**Case:** A finance agent has a valid workload identity and an API credential. Authority governance still must determine whether it may transfer funds, the allowed account and amount, the approved purpose, the expiry, the required acknowledgement, and the compensation path.

**Boundary:** It is not authentication, a prompt instruction, a static role, or an unrestricted service credential.

**System location:** AIPC Constitution, Charter, Policy, Exception, authority graph, decision envelope, and evidence requirements.

**Failure to diagnose:** A valid identity is treated as blanket authority, so the agent can use any reachable capability for an undeclared purpose.

**Adversarial pressure:** A compromised agent reuses a legitimate credential outside its delegated purpose and budget.

**Founder check - answer before revealing:** Why is a valid credential insufficient proof that an autonomous action was institutionally authorized?

<details><summary>Canonical answer</summary>

Identity establishes who or what is acting. Authority governance establishes what that principal may do, why, under which limits and obligations, for how long, with which revocation and proof requirements. A valid credential without that envelope can still enable an unauthorized action.

</details>

**Canonical anchors:** `00_PROJECT_CONTROL/PROJECT_CONSTITUTION.md#product-behavior`; `authority/rust/aipc-authority/`; `protocols/authority/v2/`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 2`

## 2. Why AIPC exists and what category it claims

AIPC v2 is the reference implementation of Policy-to-Proof Infrastructure and the compiler for agentic authority.

**Operational reason:** Agentic systems need more than an ALLOW or DENY decision: institutions must declare authority, govern change, separate decision from application, and preserve defensible proof.

**Case:** A tool-using agent receives a bounded Charter, a signed decision, an external enforcement acknowledgement, and a proof bundle that a reviewer can verify independently.

**Boundary:** AIPC is not an IAM directory, a generic policy engine, SIEM, gateway, orchestrator, or a universal compliance certificate.

**System location:** AIPC Reference Workbench, AIPC Node, AIPC Observatory, AIPC Canon, AIPL, Governance IR, protocols, and conformance.

**Failure to diagnose:** The category changes with the audience, causing AIPC to sound like whichever adjacent product is currently being discussed.

**Adversarial pressure:** A hostile reviewer claims AIPC merely wraps an existing policy decision point with marketing language.

**Founder check - answer before revealing:** Can you define AIPC in one stable sentence without describing it as IAM, SIEM, a gateway, or an orchestration framework?

<details><summary>Canonical answer</summary>

AIPC controls what autonomous systems may do, governs how that authority changes, and preserves verifiable proof of consequential decisions; technically, it is Policy-to-Proof Infrastructure and a compiler for agentic authority.

</details>

**Canonical anchors:** `00_PROJECT_CONTROL/PROJECT_CONSTITUTION.md`; `docs/architecture/v2/BOUNDARIES.md`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapters 1-3`

## 3. AUTHOR: from intent to portable semantics

AUTHOR is the path AIPL Author Form -> Lossless CST -> Typed Semantic AST -> Canonical Form -> Governance IR.

**Operational reason:** Humans need readable intent, tools need lossless editing, compilers need closed typed meaning, and independent implementations need a portable representation that does not depend on UI or syntax.

**Case:** A policy source is parsed without losing comments or unknown tokens, validated as typed authority semantics, canonicalized for stable identity, and emitted as Governance IR for Node, targets, and conformance.

**Boundary:** The Author Form is not the runtime representation, the CST is not the semantic model, and Governance IR is not a replacement for the human authoring experience.

**System location:** AIPL toolchain, aipl-syntax, aipl-ast, aipl-ir, compiler, language service, and public protocols.

**Failure to diagnose:** A UI or target adapter invents semantic rules, or formatting changes silently change semantic identity.

**Adversarial pressure:** An unsupported construct is silently dropped during lowering, producing a target policy that appears valid but is semantically weaker.

**Founder check - answer before revealing:** Why are Author Form, Lossless CST, Typed Semantic AST, Canonical Form, and Governance IR separate artifacts?

<details><summary>Canonical answer</summary>

They serve different contracts: readable intent, lossless editing, closed typed meaning, stable semantic identity, and portable target-independent interchange. Collapsing them would trade away either human usability, fidelity, semantic precision, or interoperability.

</details>

**Canonical anchors:** `docs/language/v2/LOSSLESS_CST_CONTRACT.md`; `core/rust/aipl-syntax/`; `core/rust/aipl-analyzer/`; `core/rust/aipl-ir/`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapters 5-7`

## 4. Authority hierarchy and non-amplifying delegation

The authority hierarchy is Constitution -> Charter -> Policy -> Exception -> Decision -> Attestation, with precedence that prevents a lower layer from weakening a higher one.

**Operational reason:** Institutional invariants, principal grants, restrictions, temporary deviations, runtime results, and independent evidence have different ownership and change rules.

**Case:** A Charter grants a service principal a bounded capability. A Policy narrows its use. An Exception temporarily relaxes a non-constitutional condition. A Decision records the evaluated result. An Attestation provides compatible independent evidence.

**Boundary:** An administrator, exception, or delegated principal is not above the Constitution, and delegation cannot create authority the delegator does not possess.

**System location:** Authority Registry, Charter validation, delegation-chain verification, authority graph, and signed decision/evidence contracts.

**Failure to diagnose:** A child delegation broadens scope, extends expiry, removes an obligation, or bypasses a constitutional prohibition.

**Adversarial pressure:** Two principals create a delegation cycle or chain authority through a revoked or expired parent.

**Founder check - answer before revealing:** What prevents a delegated agent from receiving more authority than its delegator?

<details><summary>Canonical answer</summary>

Effective delegated authority is intersected with the delegator's effective authority and checked for chain integrity, depth, cycles, validity, and revocation. Lower layers may restrict but cannot amplify or neutralize constitutional rules.

</details>

**Canonical anchors:** `authority/rust/aipc-authority/`; `protocols/authority/v2/`; `00_PROJECT_CONTROL/stage-contracts/E09.md`; `00_PROJECT_CONTROL/stage-receipts/E09.json`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 8`

## 5. GOVERN: the authority change lifecycle

GOVERN is the controlled lifecycle observe -> simulate -> plan -> review/approve -> apply -> selective enforce -> enforce -> drift -> rollback.

**Operational reason:** Authority changes can affect many principals and actions; they require preview, explicit approval, bounded application, drift detection, and recovery rather than direct mutation.

**Case:** A policy change is simulated against known scenarios, converted to a reviewable plan, approved by the authorized role, applied through Node, monitored for drift, and rolled back if the observed state diverges.

**Boundary:** It is not a generic workflow engine and it does not treat a successful plan calculation as proof that a change was applied.

**System location:** Workbench change review, Authority Canvas, Scenario Lab, Node apply path, drift detection, rollback, and self-governance.

**Failure to diagnose:** A reviewer approves one semantic hash but a different plan or target payload is applied.

**Adversarial pressure:** A privileged operator bypasses review, substitutes a stale plan, or suppresses drift evidence.

**Founder check - answer before revealing:** Why does AIPC separate simulate, plan, approve, apply, drift, and rollback?

<details><summary>Canonical answer</summary>

Each step answers a different control question: expected effect, exact proposed change, authorized consent, actual mutation, continuing agreement with intent, and recovery. Combining them would hide substitutions and confuse prediction with execution.

</details>

**Canonical anchors:** `docs/plan-apply.md`; `workbench/dotnet/Aipc.Workbench.App/`; `00_PROJECT_CONTROL/stage-contracts/E17.md`; `00_PROJECT_CONTROL/stage-receipts/E17.json`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 9`

## 6. Decision correctness is not enforcement correctness

Decision proof establishes that the correct policy and authority semantics produced the correct effect; enforcement proof establishes what the external control point actually applied or observed.

**Operational reason:** A correct permit or forbid can be ignored, altered, replayed, applied to a different payload, or followed by an uncertain external outcome.

**Case:** Node issues a signed permit with hashes and obligations. The adapter applies the action and returns a typed acknowledgement. Independent evidence confirms the observed result. Each link has its own state and limitation.

**Boundary:** A signed decision is not an enforcement receipt, and an enforcer's own log is not independent proof of outcome.

**System location:** Decision Protocol, enforcement adapters, acknowledgement and compensation contracts, evidence envelopes, and Claim Ledger.

**Failure to diagnose:** An irreversible action times out after dispatch; the system must not relabel uncertainty as success.

**Adversarial pressure:** An adapter substitutes a tool schema or payload after a valid decision, or replays an expired envelope.

**Founder check - answer before revealing:** What can still go wrong after AIPC makes a correct permit decision?

<details><summary>Canonical answer</summary>

The decision can be bypassed, replayed, applied to the wrong payload or tool schema, ignored, partially executed, or left without acknowledgement. AIPC therefore proves decision and enforcement separately and preserves failed or uncertain outcomes such as failed_uncompensated.

</details>

**Canonical anchors:** `runtime/rust/aipc-decision/`; `runtime/rust/aipc-enforcement/`; `protocols/runtime/v2/`; `00_PROJECT_CONTROL/stage-contracts/E10.md`; `00_PROJECT_CONTROL/stage-receipts/E10.json`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 10`

## 7. PROVE: evidence, independent attestation, and proof gaps

PROVE links source, decision, application, outcome, typed evidence, compatible attestation, claim requirements, limitations, and status without converting missing evidence into assurance.

**Operational reason:** Logs can be stale, incomplete, self-reported, out of scope, or unable to establish the specific claim under review.

**Case:** A critical claim remains UNPROVEN until it receives both an enforcement receipt and a fresh independent observation from a compatible verifier; Proof Spine preserves the path back to source.

**Boundary:** Evidence volume is not evidence sufficiency, a valid signature is not proof of claim scope, and a dashboard color is not a certification.

**System location:** Evidence Protocol, append-only ledger, Claim Ledger, Proof Spine, verifier CLI, portable proof bundles, and Observatory review surfaces.

**Failure to diagnose:** Old or unrelated evidence is reused to mark a current critical claim as VERIFIED.

**Adversarial pressure:** The enforcement component self-attests to its own success while the independent observation is missing or incompatible.

**Founder check - answer before revealing:** Why can a syntactically valid and correctly signed claim still be UNPROVEN?

<details><summary>Canonical answer</summary>

Signature and syntax establish integrity and origin, not satisfaction of the claim's typed requirements. Required evidence may be missing, stale, out of scope, incompatible, or insufficiently independent, so the honest state remains UNPROVEN or UNKNOWN.

</details>

**Canonical anchors:** `evidence/rust/aipc-evidence/`; `protocols/evidence/v2/`; `docs/accountability-ledger.md`; `00_PROJECT_CONTROL/stage-contracts/E11.md`; `00_PROJECT_CONTROL/stage-receipts/E11.json`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 11`

## 8. Black-box conformance and bounded claims

Conformance lets an independent implementation prove a precisely scoped compatibility claim by running public cases as an external process, without importing AIPC private functions.

**Operational reason:** Interoperability cannot depend on the vendor's internal implementation or on a self-assigned label.

**Case:** A third-party runner exchanges JSON over stdin/stdout, executes the cases linked to a profile and corpus version, and produces a signed result with build hash, date, expiry, environment, and limitations.

**Boundary:** Passing one profile is not AIPC product identity, universal compliance, certification, or proof of untested semantics.

**System location:** Conformance Protocol, profiles, corpus, runner, registry, clean-room sample, and signed local reference results.

**Failure to diagnose:** A product claims broad compatibility after passing a small unrelated subset or after the result has expired.

**Adversarial pressure:** The implementation detects the test harness, calls private functions, or skips negative cases while reporting success.

**Founder check - answer before revealing:** Why must the conformance runner treat implementations as black boxes?

<details><summary>Canonical answer</summary>

A black-box boundary proves observable compatibility using public contracts and prevents private implementation knowledge from becoming a hidden requirement. Claims remain bounded to the declared profile, corpus, build, environment, date, expiry, and limitations.

</details>

**Canonical anchors:** `conformance/rust/aipc-conformance/`; `conformance/profiles/`; `conformance/corpus/v2/`; `protocols/conformance/v2/`; `00_PROJECT_CONTROL/stage-contracts/E13.md`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 12`

## 9. What 'AIPC governs AIPC' means

Consequential changes to AIPC itself pass through declared authority, review, approval, promotion, provenance, and break-glass controls.

**Operational reason:** A governance system loses credibility if its own compiler amendments, plugin installs, schema changes, evidence exports, and releases bypass the controls it expects others to use.

**Case:** A Release Charter constrains who may propose, review, approve, and promote a release; provenance and signed evidence record the change path and break-glass use.

**Boundary:** Self-governance does not eliminate bootstrap trust, root custody, human authority, or deployment-specific key management.

**System location:** Release Charter evaluation, self-governance policy, rings, provenance, ECDSA release signing, and E22-E24 evidence.

**Failure to diagnose:** The same individual controls the root key, approves the change, signs the release, and verifies the resulting claim without independent checks.

**Adversarial pressure:** A break-glass path becomes the normal path or survives beyond its declared expiry and review obligations.

**Founder check - answer before revealing:** Where does self-governance end and bootstrap/root trust begin?

<details><summary>Canonical answer</summary>

AIPC can govern changes after a root authority, custody model, and initial Charter are established. The current reference proves the policy and release path, while external HSM/KMS, threshold custody, organizational separation, and bootstrap ceremony remain deployment proposals.

</details>

**Canonical anchors:** `release/rust/aipc-self-governance/`; `release/evidence/e22/`; `00_PROJECT_CONTROL/LIMITATIONS.md#E22`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 13`

## 10. Product surfaces versus the standard-facing system

AIPC separates independently inspectable meaning and compatibility artifacts from reference implementations and from the commercial operating product.

**Operational reason:** Implementers need sufficient semantics and conformance to interoperate; operators and buyers pay for reliable operation, assurance depth, product experience, integration, deployment, and support.

**Case:** Governance IR, protocols, reason codes, profiles, and corpus can be candidates for controlled distribution while Workbench, production Node operations, advanced assurance, connectors, and deployment machinery remain commercial.

**Boundary:** Distributable does not mean free or open source, and commercial does not mean semantically secret.

**System location:** Public protocols, conformance assets, partner kit, Workbench, Node, Observatory, Canon, release machinery, and R002 package factory.

**Failure to diagnose:** A public specification is intentionally incomplete, forcing implementers to depend on private behavior and undermining interoperability.

**Adversarial pressure:** A competitor attempts to reconstruct the operating product from standard-facing artifacts; the boundary must preserve complete semantics while keeping operational implementation and sensitive assets controlled.

**Founder check - answer before revealing:** Why should an enterprise pay if core semantics and protocols are inspectable?

<details><summary>Canonical answer</summary>

Inspectability creates trust and interoperability. Scarce value remains in production-grade operation, assurance, investigation, UX, deployment, integration, hardening, recovery, release discipline, data, and support. Complete semantics and a commercial moat can coexist.

</details>

**Canonical anchors:** `00_PROJECT_CONTROL/private-public-boundary.json`; `release/partner-kit/`; `workbench/dotnet/`; `node/rust/`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 16`

## 11. Integrate with adjacent systems without annexing them

AIPC consumes identity, can target or complement authorization systems, governs agent/tool protocols, and exports telemetry while retaining its authority-lifecycle and proof boundary.

**Operational reason:** Mature ecosystems already solve identity, policy evaluation, relationship authorization, protocol transport, telemetry, and security-event normalization; duplicating them would expand scope without strengthening AIPC's core claim.

**Case:** OIDC or SPIFFE supplies trusted principal identity; AIPC calculates purpose-bound effective authority; an AuthZEN/OPA/Cedar or MCP enforcement edge applies a bounded decision; OTel/OCSF carries telemetry; AIPC evidence preserves the proof contract.

**Boundary:** AIPC does not become an IdP, replace every PDP, own MCP/A2A, or treat telemetry as independently sufficient evidence.

**System location:** Identity adapter contracts, target lowering, MCP/HTTP/Kubernetes/webhook reference adapters, telemetry mappings, and conformance.

**Failure to diagnose:** An integration collapses identity into authority or telemetry into proof, losing purpose, scope, freshness, independence, or acknowledgement.

**Adversarial pressure:** A compromised connector presents a valid identity but substitutes the requested tool schema, payload, or evidence scope.

**Founder check - answer before revealing:** Where does external identity stop and AIPC authority begin?

<details><summary>Canonical answer</summary>

External identity establishes the principal and trusted claims. AIPC begins where the institution declares and calculates purpose-bound effective authority, lifecycle, obligations, enforcement expectations, evidence requirements, and redress.

</details>

**Canonical anchors:** `protocols/authority/v2/`; `docs/interop/target-matrix.md`; `docs/mcp-governance.md`; `docs/observability.md`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Chapter 15`

## 12. Claim discipline, limitations, and strategic value

AIPC distinguishes implemented current state, explicit limitations, future proposals, and external context; no status, score, or valuation is stronger than its evidence.

**Operational reason:** A technically strong system can lose credibility through unqualified production, certification, compliance, endorsement, or valuation claims.

**Case:** R001 is a verified Windows x64 Reference Edition with local/reference integrations. Production TLS, external identity, HA, KMS, WORM, SIEM binding, external custody, and independent penetration testing remain bounded limitations or proposals.

**Boundary:** A green internal receipt is not external certification, a historical valuation is not current market value, and a synthetic benchmark is not production evidence.

**System location:** Project limitations, stage receipts, signed release manifests, buyer materials, and R002 owner decision register.

**Failure to diagnose:** A proposal is described as shipped behavior or a scoped local result is presented as universal production readiness.

**Adversarial pressure:** A buyer asks for one aggregate governance score; the response must preserve the state vector, evidence, window, coverage, and unknown discipline.

**Founder check - answer before revealing:** Which strong-sounding claims must AIPC refuse today?

<details><summary>Canonical answer</summary>

AIPC must refuse universal production readiness, certification, legal compliance, independent penetration testing, external endorsement, universal third-party compatibility, or a current valuation unless separate evidence supports the exact claim.

</details>

**Canonical anchors:** `00_PROJECT_CONTROL/LIMITATIONS.md`; `release/reference-edition-r001/manifests/RELEASE-MANIFEST.json`; `release/reference-edition-r001/docs/release-r001/FINAL_LIMITATIONS.md`; `G:\AIPC_v2_MiniBook_EN-US_R001.docx#Appendix L`

## Completion test

Completion means preserving one category across the 30-second, 5-minute, and 20-minute explanations; separating identity, authority, decision, enforcement, evidence, and conformance; stating current limitations without weakening the thesis; and answering at least 80% of the 100-question bank before revealing the answer.
