# Founding Reviewer Brief

Status: private draft. Intended for one technically relevant reviewer after owner approval. No outreach is authorized.

## Thesis to attack

**An autonomous tool call needs a purpose-bound authority and proof chain that survives the boundary from identity and policy decision through external enforcement and independent review. Existing identity, policy-engine, protocol, gateway, and telemetry layers are necessary but do not individually close that chain.**

## What AIPC proposes

AIPC is Policy-to-Proof Infrastructure and a compiler for agentic authority. It expresses institutional authority, calculates effective authority without delegation amplification, governs change, emits signed decisions with bound semantic identity and obligations, separates decision correctness from enforcement correctness, and evaluates typed evidence requirements without treating missing evidence as success.

## Narrow scenario

A workload-authenticated agent requests an MCP tool that can send an external email. The institution needs to bind:

1. principal and trusted identity claims;
2. Charter owner, sponsor, purpose, capability, budget, validity, revocation, and delegation;
3. tool schema and payload hashes;
4. policy and constitutional precedence;
5. decision effect, reasons, expiry, and obligations;
6. external enforcement acknowledgement or explicit uncertainty;
7. independent observation and claim requirements;
8. source-to-outcome review and reproducible negative cases.

## Three questions to attack

1. **Boundary:** Which part of this chain is already fully and interoperably solved by existing identity, authorization, MCP, gateway, or telemetry standards?
2. **Semantics:** Where does AIPC add unnecessary vocabulary or duplicate a mature model rather than compose with it?
3. **Proof:** Which AIPC evidence or independence assumptions would fail under a real compromised adapter, partition, replay, or irreversible action?

## What evidence is available

- typed AIPL pipeline and Governance IR;
- Charter registry, non-amplifying delegation, revocation, and adversarial cases;
- signed decision and separate enforcement contracts;
- append-only evidence, independent role, Claim Ledger, Proof Spine, and portable verifier;
- black-box conformance profiles/corpus and clean-room implementation path;
- deterministic MCP/HTTP/Kubernetes/webhook reference adapters and failure modes;
- explicit R001 limitations and signed release evidence.

## What is not claimed

No universal production readiness, certification, legal compliance, external endorsement, independent penetration test, live validation of every external system, neutral standards adoption, or current market value is claimed.

## Requested output

A short adversarial review with: the strongest objection; the missing negative case; the closest existing primitive; the boundary that should be narrowed; and whether the thesis is worth a second technical session.

