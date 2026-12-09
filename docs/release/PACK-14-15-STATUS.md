# PACK-14 + PACK-15 Status

## Completed

- PACK-14 Evidence Room and Diligence Packets
- PACK-15 Premium UI Command Center

## New packages

- `packages/evidence-room`
- `packages/ui-command-center`

## New commands

```bash
aipc evidence-room <file> --out-dir <dir> [--input <json-file>] [--tests <json-file>] [--ledger-dir <dir>] [--stage draft|staging|production]
aipc command-center <file> --out-dir <dir> [--input <json-file>] [--tests <json-file>] [--ledger-dir <dir>] [--stage draft|staging|production]
```

## New API/UI contract files

- `apps/api/src/routes/command-center.ts`
- `apps/api/src/routes/evidence-room.ts`
- `apps/api/src/routes/route-catalog.ts`
- `apps/web/src/features/command-center/index.ts`

## Validation

- `npm run check`: passes
- `npm test`: 34 tests passing
- `npm run test:integration`: 20 smoke commands, 144 artifacts
- `npm run demo:all`: 25 smoke/demo commands, 168 artifacts

## Buyer-facing result

AIPC now generates both a role-specific Evidence Room and a premium Command Center preview. The product can explain policy source, graph, blast radius, compliance, runtime evidence, tests, attacks, ledger proof, screens and exports without oral founder dependency.

## Known boundaries

- PDF export is PDF-ready through Markdown/HTML render notes, not a bundled PDF engine yet.
- The Command Center is a static premium preview and contract layer in this pack; enterprise auth/DB/deployment hardening is intentionally deferred to PACK-18.
- Evidence Room states missing evidence explicitly instead of hiding it.
