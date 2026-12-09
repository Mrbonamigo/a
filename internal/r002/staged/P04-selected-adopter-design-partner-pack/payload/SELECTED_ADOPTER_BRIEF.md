# Selected Adopter Brief

Status: private draft. Proposed journey: **MCP tool authority and evidence**. External delivery requires owner, contractual, security, and rights gates.

## 1. Evaluation thesis

An organization can place a bounded AIPC authority and proof layer around one consequential MCP tool without replacing its IdP, MCP implementation, existing policy engine, or observability stack.

## 2. In-scope journey

- one named tool server;
- one high-consequence tool and one read-only comparison tool;
- one workload or service principal;
- one Charter with purpose, capabilities, prohibitions, budget, validity, revocation, and evidence requirements;
- observe -> simulate -> approved selective enforcement;
- signed decision, tool-schema/payload binding, acknowledgement, and proof bundle;
- positive, negative, replay, stale, bypass, schema-substitution, and failed-acknowledgement cases.

## 3. Integration boundary

The adopter retains identity issuance, secrets, MCP server operation, downstream API controls, and security operations. AIPC consumes verified principal claims, evaluates effective authority, emits a bounded decision, requires the configured enforcement acknowledgement, and packages evidence. No browser-held privileged secret is required.

## 4. Deployment assumptions

- private non-production environment;
- Windows x64 Reference Edition or approved equivalent evaluation host;
- local/reference PostgreSQL unless a deployment plan is separately approved;
- no internet exposure of the reference Node;
- adopter-controlled test credentials and test data only;
- clocks sufficiently synchronized for expiry/freshness tests;
- named owners for identity, tool server, AIPC evaluation, and evidence review.

## 5. Evidence contract

Each evaluated call records principal/Charter/policy/tool-schema/payload identity, decision effect and reasons, issue/expiry time, nonce/idempotency, obligations, enforcement result, independent observation where required, claim state, gaps, and limitations. Missing acknowledgement or incompatible evidence must not become verified success.

## 6. Negative cases

1. missing or revoked Charter;
2. purpose mismatch;
3. capability or budget excess;
4. delegation amplification;
5. stale or replayed decision;
6. tool-schema substitution;
7. payload substitution;
8. bypass around the declared enforcement point;
9. acknowledgement missing after dispatch;
10. self-attestation without required independence;
11. stale or out-of-scope evidence;
12. attempted browser-side privileged mutation.

## 7. Measures

- decision latency distribution on declared hardware;
- enforcement acknowledgement latency and timeout behavior;
- proportion of calls with complete required proof;
- explicit UNKNOWN/UNPROVEN/degraded/violated states;
- bypass-surface inventory and closure status;
- semantic agreement between source, Governance IR, target payload, and observed result;
- rollback and revocation time for the selected capability.

Synthetic or replay results are labeled as such and are not production observations.

## 8. Exit criteria

The evaluation succeeds only if the positive path is reproducible, every mandatory negative case fails honestly, no decision/enforcement/evidence state is collapsed, the adopter can inspect a proof bundle without founder narration, and the integration does not require AIPC to become the IdP or MCP protocol.

The evaluation stops if private production data is required, a critical semantic gap is silently lowered, a bypass cannot be bounded, the adopter cannot provide an enforcement acknowledgement, or rights/security review blocks the package.

## 9. Deliverables to the adopter

After approval: this brief, scope and claims, selected diagrams, limitations, package manifest, selected reference tooling/binaries, deterministic demo, checksums/signature, reproducibility steps, and a private exclusion report. Source disclosure is not implied.

## 10. Decision after evaluation

Possible outcomes are: stop; refine the integration contract; proceed to a controlled pilot; propose a public interoperability profile; or record a proven semantic gap for owner review. None automatically changes AIPL or the product roadmap.

