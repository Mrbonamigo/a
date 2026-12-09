# D09 - Gap Proposal Pack

Status: proposals only. None is authorized as an implementation requirement. Items already classified as solved or leave-as-is remain closed.

## GP-01 - Commercial master-brand architecture

- **Current:** GAP; technical identities AIPC, AIPL, Governance IR, Canon, Workbench, Node, and Observatory remain stable.
- **Proposal:** define naming criteria, brand architecture options above the technical lineage, target territories, domain/trademark screening workflow, and decision gates.
- **Do not do:** rename technical identities or modify code before owner and legal screening.
- **Acceptance for decision:** 3-5 screened architectures with confusion, extensibility, trademark, domain, migration, and cost trade-offs.

## GP-02 - Productized observe-to-selective-enforce onboarding

- **Current:** PARTIAL; observe, simulate, plan, approve, apply, enforce, drift, and rollback exist, while live external discovery/onboarding remains environment-specific.
- **Proposal:** one connector-neutral journey that inventories identity/tool/action surfaces read-only, shows authority and proof gaps, simulates changes, selects one enforcement point, and defines rollback before mutation.
- **Required proof:** no browser-held privileged secrets; exact source identity; preview/approved plan equality; bypass inventory; negative cases; drift and rollback evidence.
- **Owner decision:** choose first environment and whether this is a product feature or design-partner-only workflow.

## GP-03 - First three deep integrations

- **Recommendation:** (1) MCP 2026-07-28 tool authority; (2) OIDC/SPIFFE identity-to-Charter binding; (3) AuthZEN PDP/PEP edge with OTel/OCSF export as supporting telemetry.
- **Why:** strongest current market relevance, semantic fit, and ability to demonstrate AIPC without replacing mature systems.
- **Validation:** pinned versions; capability matrix; semantic mappings; unsupported-semantics failures; positive/negative/adversarial cases; performance; key/secret boundary; operational limitation.
- **Owner decision:** select one primary and one secondary integration; the third remains research until evidence justifies scope.

## GP-04 - External verifier custody pilot

- **Current:** PARTIAL; the independent role exists inside the trusted reference boundary, but organizational custody is not external.
- **Options:** separate internal security function; design partner verifier; specialist assurance provider; customer-held verifier; multi-party/threshold verification.
- **Required design:** key issuance/rotation/revocation; trust roots; evidence transport; freshness; WORM/retention; outage/partition behavior; liability and dispute process; recovery; privacy/minimization.
- **Acceptance:** a critical claim can be verified or left UNPROVEN without the AIPC operator controlling the verifying key or evidence source.

## GP-05 - Self-governance bootstrap and threshold custody

- **Current:** PARTIAL; Release Charter, rings, provenance, signing, and break-glass are implemented in reference scope.
- **Proposal:** model root ceremony, HSM/KMS, M-of-N approval/signing, separation of duties, geographic/organizational recovery, key compromise, quorum loss, emergency revocation, and reconstitution.
- **Failure cases:** insider collusion, unavailable signer, stale member, compromised HSM operator, split-brain approval, break-glass normalization, lost root.
- **Owner decision:** target assurance level and acceptable operational complexity.

## GP-06 - Reproducible benchmark suite

- **Current:** PARTIAL; reference synthetic/scale evidence exists and is not a production throughput claim.
- **Suite:** compile and semantic hash; authority graph calculation; decision latency; acknowledgement path; evidence ingestion; claim evaluation; Proof Spine traversal; plan/simulate/apply; drift; rollback; conformance; package verification.
- **Reporting contract:** hardware/OS/runtime/database; dataset and seed; warm/cold state; percentiles; concurrency; coverage; failures; evidence overhead; limitations; exact commit/artifact hash.
- **Anti-gaming:** no single aggregate score; publish state vector and raw result bundle.

## GP-07 - Canonical public non-goals page

- **Current:** PARTIAL; boundaries exist across Constitution, limitations, mini-book, and handoffs.
- **Proposal:** after owner/IP approval, promote the R002 English non-goals candidate into one authoritative Canon-linked page with version, owner, review cadence, and bidirectional links.
- **Acceptance:** all external packs import the same content; no copied divergence.

## Leave-as-is controls

- Do not expand AIPL vocabulary without a proven semantic gap and conformance plan.
- Do not rewrite the Rust/Avalonia/PostgreSQL architecture by preference.
- Do not merge decision and enforcement proof.
- Do not introduce a universal aggregate governance score.
- Do not treat identity as authority or telemetry as proof.

