# AIPC Transfer Checklist

## Package contents
- [x] Source packages: `source/packages`
- [x] Applications: `source/apps`
- [x] Scripts: `source/scripts`
- [x] Examples: `source/examples`
- [x] Documentation: `docs`
- [x] OpenAPI: `docs/openapi`
- [x] Buyer room: `buyer-room`
- [x] Demo artifacts: `demo-artifacts`
- [x] Security: `security`
- [x] Test results: `test-results`
- [x] Screenshots: `screenshots`

## Buyer handoff steps
- Share package ZIP and checksum inventory.
- Share README, deployment guide, demo trilogy, security summary, test matrix, and private competitive materials only inside the controlled data room.
- Ask buyer technical reviewer to run `npm ci`, `npm run build`, `npm test`, `npm run docker:smoke`, and `npm run release:verify`.
- Review limitations before any external claim: no certification, no legal advice, no official compatibility unless independently validated.
- Bind buyer-specific identity, KMS, SIEM, storage, and deployment controls during integration.

Checksum entries: **343**
