# Technical Validation

`$ npm ci`
`$ npm run check`
`$ npm test`
`$ npm run test:integration`
`$ npm run demo:all`
`$ node dist/apps/cli/src/index.js final-gate examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/final-gate --stage production`

# Test Matrix

| Layer | Command | Expected | Evidence |
|---|---|---|---|
| Install | `npm ci` | Dependencies install from lockfile. | terminal output / smoke-summary.json |
| Build | `npm run check` | TypeScript compiles without errors. | dist generated from source |
| Unit/integration | `npm test` | All node:test suites pass. | test output |
| Smoke quick | `npm run test:integration` | Core CLI artifacts generate. | .artifacts/baseline/smoke-summary.json |
| Full demo | `npm run demo:all` | All buyer-demo artifacts generate. | .artifacts/baseline/ |
| Final gate | `aipc final-gate ...` | Buyer room and checksums generate. | .artifacts/final-gate/final-gate-report.json |

