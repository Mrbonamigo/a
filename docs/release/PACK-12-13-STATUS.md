# PACK-12 + PACK-13 Status

## Scope

This release implements:

- PACK-12 Red Team / Attack Simulation Lab
- PACK-13 Accountability Ledger v2

## PACK-12 delivered

- `packages/attack-sim`
- Built-in OWASP-style agentic attack profiles
- Scenario families: prompt injection, tool misuse, privilege abuse, data exfiltration, rogue agent, memory poisoning, supply-chain tool risk, unexpected code execution
- CLI command `aipc attack-sim`
- JSON and Markdown exports
- Evidence artifact descriptor for future Evidence Room integration
- Custom scenario fixture in `examples/attacks/owasp-agentic-demo.attack-scenarios.json`

## PACK-13 delivered

- `packages/ledger-v2`
- Signed event wrappers with local-dev signature caveat
- Merkle checkpoint generation and verification
- Privacy views: full, redacted, counsel, buyer, regulator
- Storage adapter catalog: local fs, SQLite, Postgres, object storage/WORM path
- Retention policy metadata
- Legal hold metadata
- CLI commands `aipc ledger-v2-export` and `aipc ledger-v2-verify`

## Validation

Expected validation commands:

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

## Known boundary

Attack simulation validates defined scenarios, not universal invulnerability. Ledger v2 local signatures are technical transfer/diligence artifacts, not qualified digital signatures or external notarization.
