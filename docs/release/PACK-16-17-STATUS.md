# PACK-16 + PACK-17 Status

## Scope delivered

- PACK-16: Guided onboarding and demo scenarios.
- PACK-17: Policy packs and ecosystem hooks.

## New packages

- `packages/guided-onboarding`
- `packages/policy-packs`

## New CLI commands

```bash
aipc onboarding <file> --out-dir <dir>
aipc demo-scenarios <file> --out-dir <dir>
aipc pack list [--packs-dir <dir>]
aipc pack install <pack-name> [--packs-dir <dir>]
aipc pack remove <pack-name> [--packs-dir <dir>]
aipc pack verify <pack-dir>
aipc pack build <pack-dir>
aipc pack publish-local <pack-dir> [--marketplace-dir <dir>]
```

## Acceptance notes

- Onboarding is persona-based and buyer-safe by default.
- Demo scenarios include graph, blast, compliance and evidence exports.
- Policy packs are versioned, checksum-verifiable and locally installable.
- Built-in catalog includes 12 starter packs.
