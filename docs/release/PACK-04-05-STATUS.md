# PACK-04 + PACK-05 Status

## Scope delivered

### PACK-04: Plan engine

Implemented a deterministic plan engine with:

- `packages/plan-engine`
- `aipc plan <file> --state <dir> --out-dir <dir>`
- plan hash verification
- `plan.json`
- `plan-summary.md`
- `plan-risk-delta.json`
- `plan-compliance-delta.json`
- `plan-graph-delta.json`
- candidate manifest/runtime/graph artifacts
- change classes: add, remove, modify, restrict, expand, approval-change, evidence-change, runtime-surface-change
- exit codes: 0 no-op, 2 changes, 3 blockers

### PACK-05: Apply, rollback, drift, suspend

Implemented a local state backend with:

- `packages/state-backend`
- `aipc apply <plan-json> --state <dir>`
- `aipc rollback --state <dir> --policy-name <name>`
- `aipc drift <file> --state <dir>`
- `aipc suspend --state <dir> --policy-name <name>`
- state locks
- production apply approval/change-reason gate
- applied artifact persistence
- rollback evidence events
- source/state/runtime drift report
- active suspension records

## Validation

Validated with:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

Current test suite includes 24 tests, including PACK-04/PACK-05 direct tests for plan hashing, apply, drift, rollback, and suspend.

## Notes

The implementation intentionally keeps the state backend local and deterministic for now. This is the correct substrate for later enterprise deployment work, where SQLite/Postgres, RBAC, API routes, and runtime PDP integration can sit on top without rewriting the plan/apply semantics.
