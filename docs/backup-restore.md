# Backup and Restore Runbook

## What to back up

- Database: sqlite
- Evidence/object storage: local
- Registry/state directories: `.registry`, `.aipc-state`, release artifacts
- Ledger directories and Merkle checkpoints

## Restore check

1. Restore database and object storage.
2. Run `npm ci && npm run build`.
3. Run `aipc ledger-v2-verify` against restored ledger checkpoints.
4. Run `aipc drift` against the active policy and runtime artifact.
5. Re-export Evidence Room and compare release checksums.

## Caveat

Local filesystem demos are portable, but production-grade WORM/object-lock guarantees depend on the configured storage provider.
