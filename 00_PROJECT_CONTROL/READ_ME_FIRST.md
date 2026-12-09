# AIPC v2 project control

This directory is the mandatory entry point for every implementation stage.

Read in this order:

1. `PROJECT_CONSTITUTION.md`
2. `AUTHORITY_ORDER.md`
3. `GREEN_EVIDENCE_REGISTRY.json`
4. `SOURCE_DESTINATION_MATRIX.csv`
5. `ROADMAP_EXECUTION.md`
6. `DECISION_LOG.md`
7. `LIMITATIONS.md`
8. the active contract in `stage-contracts/`

Execution rules:

- Work on one stage at a time, E00 through E24.
- Before editing, create a Touched Scope Manifest.
- Reuse frozen-green evidence by checksum.
- Compile and test only changed scopes and real transitive dependents.
- Do not delete v1 content without a destination, compatibility preservation, or justified quarantine.
- Record owner decisions as pending and continue with independent work.
- Close a stage only when its literal gate is satisfied.

`baseline-manifest.json` and `SOURCE_DESTINATION_MATRIX.csv` cover every file received in the accepted ZIP. Generated v2 files are tracked by stage evidence instead of being retroactively added to the immutable baseline.

