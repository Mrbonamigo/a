# PACK-10 + PACK-11 Status

## Scope delivered

PACK-10 delivered Compliance Library Expansion with framework pack model, evidence requirements, gap severity, remediation engine, evidence completeness scoring and persona export profiles.

PACK-11 delivered Policy Test Harness with JSON suite support, decision assertions, policy coverage, golden traces and CI-style exit codes.

## New packages

- `packages/compliance-library`
- `packages/test-harness`

## New commands

```bash
aipc compliance-library <file> --out-dir <dir> [--stage <draft|staging|production>]
aipc test <file> --tests <json-file> --out-dir <dir> [--coverage] [--regression] [--stage <draft|staging|production>]
```

## Demo artifacts

- `.artifacts/baseline/finance-compliance-library/`
- `.artifacts/baseline/finance-policy-tests/`

## Guardrails preserved

- Framework output remains technical governance evidence, not legal advice.
- Policy test success is evidence for covered scenarios, not proof of invulnerability.
- Compliance gaps and missing artifacts are explicit.
- The CLI remains executable from fresh clone after `npm ci` and `npm run build`.
