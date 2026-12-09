# Canonical Source Register

Status: private working register. Paths are relative to the AIPC repository unless an absolute path is shown.

## Governing sources

1. `G:\AIPC_v2_Reference_Edition_Roadmap_R001.docx` — highest-authority R001 destination roadmap.
2. `00_PROJECT_CONTROL/PROJECT_CONSTITUTION.md` — non-negotiable architecture and product behavior.
3. `00_PROJECT_CONTROL/AUTHORITY_ORDER.md` — precedence and owner-decision rule.
4. `00_PROJECT_CONTROL/LIMITATIONS.md` — current claim boundaries.
5. `00_PROJECT_CONTROL/ROADMAP_EXECUTION.md` — E00-E24 closure state.
6. `00_PROJECT_CONTROL/stage-contracts/` and `stage-receipts/` — literal gates and closure evidence.
7. `G:\AIPC_v2_MiniBook_EN-US_R001.docx` — audited comprehension and strategy explanation.
8. `G:\AIPC_v2_Strategic_Handoff_R001.docx` — reconciled strategic hypotheses.
9. `G:\AIPC_v2_Founder_Comprehension_Externalization_Work_Handoff_R002.docx` — current execution mandate.

## Technical truth anchors

- AIPL and semantics: `docs/language/v2/LOSSLESS_CST_CONTRACT.md`, `core/rust/aipl-syntax/`, `core/rust/aipl-ast/`, `core/rust/aipl-ir/`.
- Authority: `authority/rust/aipc-authority/`, `protocols/authority/v2/`.
- Runtime and enforcement: `runtime/rust/aipc-decision/`, `runtime/rust/aipc-enforcement/`, `protocols/runtime/v2/`, `docs/runtime-enforcement-fabric.md`.
- Evidence and proof: `evidence/rust/aipc-evidence/`, `protocols/evidence/v2/`, `docs/accountability-ledger.md`, `docs/evidence-room.md`.
- Conformance and assurance: `conformance/rust/aipc-conformance/`, `conformance/rust/aipc-assurance/`, `conformance/profiles/`, `conformance/corpus/v2/`.
- Products: `workbench/dotnet/`, `observatory/dotnet/`, `canon/`, `node/rust/`.
- Self-governance: `release/rust/aipc-self-governance/`, `release/evidence/e22/`.
- Interoperability: `protocols/`, `docs/interop/target-matrix.md`, `docs/observability.md`, `docs/mcp-governance.md`.
- Release evidence: `release/reference-edition-r001/manifests/`, `release/reference-edition-r001/evidence-room/`.

## Source-use rule

Every R002 claim is labeled as one of:

- `CURRENT`: implemented or specified in the current workspace and supported by a canonical anchor.
- `LIMITATION`: an explicit current boundary.
- `PROPOSAL`: future decision support; not a product requirement or implemented claim.
- `EXTERNAL_CONTEXT`: dated information from a primary external source; never promoted above AIPC authority.

