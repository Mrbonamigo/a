# AIPC Private Competitive Matrix

**Classification:** private/data-room only  
**Generated:** 2026-05-31T00:48:07.855Z
**Policy:** mcp_tool_governance@1.0.0


## Handling rules

- Private / data-room only. Do not publish as a public competitor attack page.
- Use architecture, workflow, tests, artifacts, and limitations as the basis for differentiation.
- Do not make factual claims about a named competitor unless independently verified immediately before use.
- Do not imply certification, official compatibility, legal advice, regulatory approval, or production penetration testing.
- Do not expose unrelated Cyravon materials, portfolio inventory, internal pricing sheets, or non-AIPC assets.

## Category matrix

| Market layer | Competitor strength | Typical gap | AIPC position |
|---|---|---|---|
| Agent identity / agent access | Strong answer to who the agent is, which service or workload owns it, and how identity is issued. | Often stops before policy lifecycle, risk simulation, plan review, rollback, and proof-grade evidence. | AIPC complements identity by defining what behavior is allowed, under which policy version, with which approvals and evidence. |
| Runtime governance platforms | Runtime allow/deny controls, logs, enforcement hooks, and operational visibility. | Can be runtime-bound and less strong as upstream source-of-truth, compiler, plan/apply lifecycle, and standard-candidate language. | AIPC sits upstream as policy language, compiler, test lab, plan/apply/rollback, multi-target export, and evidence lifecycle. |
| MCP gateways | Tool-call mediation, tool registry, server trust and schema-level gateway behavior. | May not own broader policy intent, change review, blast-radius simulation, evidence room, SIEM trace, or multi-runtime governance. | AIPC treats MCP as one enforcement surface governed by a broader policy lifecycle and proof layer. |
| GRC / AI governance dashboards | Organizes obligations, inventories, assessments, workflows, and management visibility. | Often dashboard-first and not executable at runtime, not compiler-backed, and not source-map-linked to decisions. | AIPC is executable governance-as-code with runtime decisions, ledger proof, evidence exports, tests, and artifacts. |
| OPA/Rego/Cedar-only stacks | Mature policy evaluation primitives and familiar enterprise authorization patterns. | Usually not agent-native language, buyer-readable policy lifecycle, MCP/K8s/runtime bundle, or evidence-room product. | AIPC can emit into these substrates while preserving AIPL as the agent-native governance source language. |
| Policy compiler / control-plane layer | Defines source-of-truth, validates changes, compiles outputs, simulates risk, applies safely, and proves decisions. | This is the category AIPC aims to own rather than a competitor category it merely reacts to. | AIPC combines language, compiler, runtime surfaces, observability, evidence room, UI, demos, tests, and transfer package. |

## Battlecards

- [Battlecard: runtime governance platforms](./runtime-governance.md)
- [Battlecard: MCP gateways](./mcp-gateways.md)
- [Battlecard: agent identity layers](./identity-layers.md)
- [Battlecard: GRC and AI governance dashboards](./grc-ai-governance.md)
- [Battlecard: OPA/Rego/Cedar-only policy stacks](./opa-rego-cedar.md)

## Buyer-specific value cases

- [Buyer-specific value case: Microsoft archetype](./buyer-specific-microsoft.md)
- [Buyer-specific value case: Kyndryl / managed enterprise services archetype](./buyer-specific-kyndryl.md)
- [Buyer-specific value case: Palo Alto / IBM / security platform archetype](./buyer-specific-security-platform.md)

## Standard-option memo

AIPC is valuable as software, but its higher strategic optionality comes from becoming a standard-shaping policy lifecycle layer for governed AI agents: language, compiler, runtime surfaces, proof, tests, UI, and buyer-room transfer package moving together.

- A buyer could absorb AIPC not only to add features, but to influence how agent governance is described, implemented, reviewed, and evidenced.
- The language/compiler layer makes AIPC harder to commoditize than a dashboard or single-runtime hook.
- Interoperability exports preserve value even if enforcement substrates fragment across runtimes, identity stacks, and gateway products.
- Evidence and demo packaging make the category understandable to CISO, platform engineering, legal/compliance, and M&A reviewers.

## Review checklist

- MANUAL-REVIEW — Named competitor facts require fresh factual review before buyer use. (docs/private-competitive/*)
- PASS — Documents are marked private/data-room-only and avoid public-attack framing. (docs/private-competitive/overview.md)
- PASS — Official compatibility/certification claims are explicitly avoided. (docs/private-competitive/overview.md)
- PASS — AIPC value is defended through language, compiler, runtime surfaces, evidence, tests, UI, and transfer package. (release/demo-artifacts + release/test-results + docs/language)
