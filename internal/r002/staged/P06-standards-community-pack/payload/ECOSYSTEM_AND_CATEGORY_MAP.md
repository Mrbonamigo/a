# D03 - Ecosystem and Category Map

Research cut: **14 August 2026**. Status: private decision support. All external links point to primary project or standards-body sources listed in `sources/EXTERNAL_SOURCE_REGISTER.md`.

## Category position

AIPC's stable category is **Policy-to-Proof Infrastructure / authority governance for agentic systems**. It sits between institutional intent and independently reviewable outcome:

```text
IDENTITY INPUTS       AUTHORITY GOVERNANCE                  EXECUTION EDGES        TELEMETRY / REVIEW
OIDC · SPIFFE   ->    AIPL · Charter · Policy              MCP · A2A · APIs   ->   OTel · OCSF · SIEM
                      effective authority                  PDP/PEP targets         external observations
                      lifecycle · decision · obligations
                      evidence requirements · proof
```

The map classifies overlap without assuming that an adjacent standard must be absorbed into AIPC.

## Identity and workload identity

### OpenID Connect and OAuth 2.0 security

- **Classification:** INTEGRATION / INPUT; REFERENCE / PRIOR ART.
- **Evidence:** OpenID Connect defines an identity layer over OAuth 2.0. RFC 9700 is the current OAuth 2.0 security BCP at this research cut.
- **Exact overlap:** signed identity/issuer claims, token audience, expiry, nonce/state, client/resource boundaries, and authentication context are inputs relevant to an AIPC principal and decision.
- **Exact non-overlap:** neither specification defines AIPC's Constitution/Charter hierarchy, purpose-bound delegation, authority budgets, change lifecycle, external enforcement acknowledgement, typed claim requirements, or Proof Spine.
- **AIPC conclusion:** consume verified identity; do not become an identity provider or invent custom token validation.
- **Commercial implication:** enterprise IdP integration lowers adoption friction, while the monetizable layer remains authority modeling, change control, enforcement contracts, and proof.

### SPIFFE / SPIRE

- **Classification:** INTEGRATION / INPUT; ADJACENT STANDARD.
- **Evidence:** SPIFFE v1.15.2 defines workload identity, SVID profiles, trust domains, federation, and a Workload API.
- **Exact overlap:** workload identity and credential delivery for services that may act as AIPC principals or enforcement components.
- **Exact non-overlap:** SPIFFE does not define institutional purpose, capability budgets, non-amplifying delegation, runtime obligations, proof gaps, or AIPC claims.
- **AIPC conclusion:** a strong candidate for the workload identity edge; identity stops before AIPC calculates effective authority.
- **Commercial implication:** a deep SPIFFE/OIDC adapter is more valuable than building another credential system.

## Authorization and policy

### OpenID AuthZEN Authorization API 1.0

- **Classification:** ADJACENT STANDARD; INTEGRATION / INPUT; TARGET / OUTPUT.
- **Evidence:** the January 2026 Final Specification standardizes PDP-to-PEP evaluation and search interactions.
- **Exact overlap:** authorization requests and decisions between policy decision and enforcement points.
- **Exact non-overlap:** AuthZEN intentionally abstracts PDP internals and does not prescribe AIPC's authoring language, authority hierarchy, lifecycle, evidence sufficiency, Claim Ledger, or conformance corpus.
- **AIPC conclusion:** the strongest current standard candidate for an external authorization API edge. Map a bounded AIPC decision subset without discarding hashes, obligations, expiry, or evidence expectations.
- **Commercial implication:** native AuthZEN interoperability could reduce integration cost and avoid proprietary PDP/PEP transport lock-in.

### Open Policy Agent / Rego

- **Classification:** TARGET / OUTPUT; PARTIAL COMPETITOR; REFERENCE / PRIOR ART.
- **Evidence:** OPA is a general-purpose policy engine; Rego evaluates structured data and decouples policy decision-making from enforcement. OPA 1.0 made Rego v1 syntax the default.
- **Exact overlap:** policy-as-code, evaluation, decision points, tests, bundles, and deployment across gateways/Kubernetes/services.
- **Exact non-overlap:** OPA does not by itself supply AIPC's institutional authority objects, lossless AIPL pipeline, change authority, decision/enforcement proof split, evidence requirements, Proof Spine, or product family.
- **AIPC conclusion:** retain OPA/Rego as a lowering target and possible PDP integration. Do not claim that AIPC replaces OPA.
- **Commercial implication:** semantic-fidelity tooling and drift/differential evidence around OPA targets can be a paid integration surface.

### Cedar

- **Classification:** TARGET / OUTPUT; PARTIAL COMPETITOR; REFERENCE / PRIOR ART.
- **Evidence:** Cedar 4.5 models principal-action-resource-context policies and returns Allow/Deny with diagnostics; forbid precedence and default deny are explicit.
- **Exact overlap:** typed authorization policy, principal/action/resource/context, permit/forbid decisions, schema validation, and formal analysis.
- **Exact non-overlap:** Cedar does not own AIPC Charters, purpose and autonomy budgets, governance lifecycle, external acknowledgement, evidence chain, or Claim Ledger.
- **AIPC conclusion:** preserve the existing Cedar lowering contract and fail explicitly where Governance IR semantics cannot be represented.
- **Commercial implication:** verified semantic lowering and counterexample-driven migration can lower enterprise adoption risk.

### OpenFGA

- **Classification:** INTEGRATION / INPUT; PARTIAL COMPETITOR; REFERENCE / PRIOR ART.
- **Evidence:** OpenFGA is a CNCF-hosted relationship-based authorization system inspired by Zanzibar, with models, tuples, conditions, APIs, SDKs, and multiple datastores.
- **Exact overlap:** graph-shaped relationships, object-level permissions, and authorization checks.
- **Exact non-overlap:** AIPC's authority graph includes Charters, delegation constraints, purpose, budgets, lifecycle, runtime obligations, and proof; it is not simply a relationship tuple store.
- **AIPC conclusion:** treat OpenFGA as a relationship/permission input or enforcement decision service where appropriate, not as a replacement for the AIPC authority model.
- **Commercial implication:** a scoped identity-to-authority integration can reuse enterprise relationship data without annexing its storage model.

## Agent and tool protocols

### Model Context Protocol (MCP)

- **Classification:** ADJACENT STANDARD; TARGET / OUTPUT; INTEGRATION.
- **Evidence:** the 2026-07-28 MCP release adds a stateless core, extension framework, Tasks, Apps, authorization hardening, and deprecation policy. Official security guidance prohibits token passthrough and addresses confused deputy, SSRF, session hijacking, local-server execution, and scope minimization.
- **Exact overlap:** tool discovery/calls, client-server transport, OAuth-based authorization, per-call approval, tool schemas, tasks, and security-sensitive agent-to-tool boundaries.
- **Exact non-overlap:** MCP does not define the institution's complete authority hierarchy, plan/apply lifecycle, independent outcome proof, Claim Ledger, or AIPC release governance.
- **AIPC conclusion:** MCP is a first-priority deep integration. Bind tool schema, payload, principal, Charter, decision, obligations, acknowledgement, and evidence across the call.
- **Commercial implication:** MCP authority governance is a narrow, demonstrable design-partner journey with immediate market relevance.

### Agent2Agent (A2A) Protocol

- **Classification:** ADJACENT STANDARD; INTEGRATION / INPUT; future TARGET / OUTPUT.
- **Evidence:** A2A v1.0 is the stable protocol for discovery, task collaboration, artifacts, and interaction between opaque agentic applications.
- **Exact overlap:** agent discovery, delegated tasks, multi-agent interaction, identity/security metadata, and remote execution boundaries.
- **Exact non-overlap:** A2A does not by itself prove that a delegated task stayed within institutional authority, budgets, obligations, or evidence requirements.
- **AIPC conclusion:** map A2A task/delegation boundaries to AIPC Charters and decision/evidence envelopes; do not make AIPC an agent messaging protocol.
- **Commercial implication:** A2A becomes the second candidate integration after MCP, gated by a concrete enterprise scenario and semantic-fidelity test plan.

## Observability and security telemetry

### OpenTelemetry

- **Classification:** TARGET / OUTPUT; ADJACENT STANDARD.
- **Evidence:** OpenTelemetry Specification 1.59.0 defines vendor-neutral APIs, SDKs, traces, metrics, logs, resources, context, OTLP, and versioned schemas.
- **Exact overlap:** runtime traces, measurements, correlation, resources, logs, and export to observability backends.
- **Exact non-overlap:** telemetry is not inherently signed, scoped evidence satisfying an AIPC claim; span success does not prove authorization or enforcement correctness.
- **AIPC conclusion:** export rich telemetry with stable correlation and schema identity; preserve a separate evidence envelope and Claim Ledger.
- **Commercial implication:** OTel-native operation reduces integration friction while AIPC's differentiated value remains evidence sufficiency and proof navigation.

### OCSF

- **Classification:** TARGET / OUTPUT; ADJACENT STANDARD.
- **Evidence:** OCSF 1.8.0 is an implementation-neutral security-event schema and adds AI-operation related profile/objects, including AI model, message context, token, and privilege information.
- **Exact overlap:** normalized security events, findings, identity/privilege data, AI operation context, and SIEM ingestion.
- **Exact non-overlap:** OCSF does not determine AIPC authority semantics or whether an event satisfies a typed proof requirement.
- **AIPC conclusion:** emit OCSF-compatible security events without treating normalization as independent attestation.
- **Commercial implication:** OCSF export supports buyer security operations and incident review without requiring a proprietary event schema.

## Governance, risk, and agent security

### NIST AI RMF / GenAI Profile / AI Agent Standards Initiative

- **Classification:** REFERENCE / PRIOR ART; ADJACENT STANDARDIZATION CONTEXT.
- **Evidence:** NIST AI 600-1 profiles AI RMF for generative AI; NIST AI 100-2 E2025 supplies adversarial ML terminology; the 2026 AI Agent Standards Initiative focuses on industry-led standards, open protocols, agent security, identity, and authorization.
- **Exact overlap:** risk governance, evidence-aware evaluation, security, identity/authorization, interoperability, and voluntary standards context.
- **Exact non-overlap:** NIST guidance does not implement AIPC or endorse its semantics, products, or claims.
- **AIPC conclusion:** map requirements and evidence where useful; never claim NIST compliance or endorsement without a defined, validated scope.
- **Commercial implication:** current NIST activity validates the importance of the problem category, not AIPC market adoption.

### OWASP Top 10 for Agentic Applications 2026

- **Classification:** REFERENCE / PRIOR ART; SECURITY TEST INPUT.
- **Evidence:** the 2026 framework identifies risks including goal hijack, tool misuse, identity/privilege abuse, agentic supply chain, code execution, memory/context poisoning, and rogue agents.
- **Exact overlap:** threats to tool authority, delegation, identity, connectors, supply chain, memory/context, and bypass surfaces.
- **Exact non-overlap:** OWASP provides a risk framework, not an AIPC authority language, runtime, proof system, or certification.
- **AIPC conclusion:** map OWASP risks to adversarial cases and proof requirements; preserve explicit gaps where current controls are local/reference only.
- **Commercial implication:** the security evaluation pack can use OWASP terminology to make AIPC's threat coverage legible to reviewers.

## Competition conclusion

No mapped technology is a direct full-stack competitor to the complete AIPC claim at this research cut. OPA, Cedar, OpenFGA, and authorization platforms are **partial competitors** at policy/authorization layers. MCP and A2A are **adjacent standards and integration surfaces**. OIDC and SPIFFE are **identity inputs**. OpenTelemetry and OCSF are **telemetry outputs**. NIST and OWASP are **governance/security references**.

This is a bounded conclusion, not proof that no direct competitor exists. A separate market-wide commercial landscape would require broader vendor research and a dated methodology.

## Recommended integration order (proposal)

1. **MCP tool authority** — strongest immediate semantic and buyer fit.
2. **OIDC/SPIFFE identity to Charter binding** — essential enterprise trust boundary.
3. **AuthZEN authorization API edge** — current interoperability opportunity for PDP/PEP communication.
4. **OpenTelemetry + OCSF exports** — operational adoption and security review.
5. **A2A delegated-task governance** — high strategic fit after a concrete multi-agent scenario is selected.
6. **OPA/Cedar/OpenFGA deep fidelity tracks** — continue as targets/integrations with differential and negative-case evidence.

All six are proposals. They do not modify the current architecture or imply production validation.

