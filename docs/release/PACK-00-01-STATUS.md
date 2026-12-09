# PACK-00 + PACK-01 Status

## Progress

Packs concluídos: 2/20  
Packs desta rodada: 00-01  
Status: complete and validated

## PACK-00 delivered

- Reproducible baseline established.
- TypeScript build blocker fixed in `packages/accountability-ledger`.
- Local gates added to `package.json`:
  - `npm run check`
  - `npm run test:unit`
  - `npm run test:integration`
  - `npm run demo:all`
- Smoke script added at `scripts/smoke-test.mjs`.
- Baseline artifacts generated under `.artifacts/baseline/`.
- Current-state and architecture docs added.
- Release checklist added for future packs.

## PACK-01 delivered

- AIPL v1 parser support for agent-native blocks.
- Backward-compatible `aipl.v0` behavior preserved.
- AST and manifest now preserve agentic metadata.
- AIPL v1 migration package added.
- CLI command added:

```bash
aipc migrate <file> --from v0 --to v1 [--out-dir <dir>]
```

- AIPL v1 examples added:
  - `examples/agentic/enterprise-agent-v1.aipl`
  - `examples/agentic/support-pii-agent-v1.aipl`
  - `examples/agentic/finance-agent-v1.aipl`
  - `examples/agentic/mcp-tool-governance-v1.aipl`
- Tests added for AIPL v1 compile metadata and migration behavior preservation.

## Validated commands

Executed successfully before packaging:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

Fresh ZIP validation also passed:

```bash
npm ci
npm run check
npm test
npm run test:integration
```

## Test result

```text
19 tests passed
0 failed
```

## Pending risk / next pack

PACK-02 should formalize versioned schema contracts and generated JSON Schema. Current AIPL v1 support intentionally preserves metadata and compatibility, but PACK-02 should make contracts stricter before PACK-03 Graph IR.
