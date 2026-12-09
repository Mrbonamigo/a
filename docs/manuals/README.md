# AIPC Manual Suite

Policy context: mcp_tool_governance
Generated: 2026-05-31T00:00:00.000Z

| Manual | Audience | Purpose |
|---|---|---|
| [AIPC Technical Manual](./AIPC-Technical-Manual.md) | Technical/product reviewers, platform engineering, security engineering and integration teams. | Explain architecture, packages, data flow, CLI/API/web surfaces, compiler targets, security controls, tests, deployment and extension points. |
| [AIPC Layperson Manual](./AIPC-Layperson-Manual.md) | Executives, legal/compliance reviewers, M&A reviewers and non-technical buyers. | Explain what AIPC does, why agent governance needs lifecycle, what each major module means and how to read evidence outputs. |
| [AIPC Operator Quickstart](./AIPC-Operator-Quickstart.md) | Technical reviewer or operator running a local diligence/demo environment. | Provide install, seed, run web/API, run demos, export packets, verify checksums and reset state instructions. |
| [AIPC Buyer Review Guide](./AIPC-Buyer-Review-Guide.md) | M&A reviewer, strategic buyer, technical diligence lead or executive sponsor. | Provide 3-minute scan, 60-minute review and deep-dive paths that map product evidence to buyer questions. |
| [AIPC Limitations and Responsibilities](./AIPC-Limitations-and-Responsibilities.md) | All reviewers, especially legal, security, M&A and buyer integration teams. | State honest boundaries around production integration, certification, legal/regulatory advice, external identity, KMS and SIEM binding. |

## Zero-founder-dependency checks
- PASS — technical_navigation: Technical reviewers receive architecture, package map, commands, extension points and test/deployment routes.
- PASS — non_technical_explanation: Executive/legal buyers receive a plain-language guide with module meanings and evidence-reading instructions.
- PASS — operator_runbook: Operator quickstart includes install, seed, web/API, demos, exports, checksums and reset.
- PASS — limitations_visible: Limitations and buyer responsibilities are explicit, strength-preserving and separated from product defects.
- PASS — portfolio_isolation: Manuals explain AIPC only and do not reference other portfolio assets.

## Command index
- `npm test`
- `npm run dev:api`
- `npm run dev:web`
- `npm run docker:smoke`
- `npm run demo:trilogy`
- `npm run onboarding:build`
- `npm run manuals:build`
- `npm run release:verify`
- `npm install`
- `npm run build`
- `npm run seed:demo`
- `npm run docker:reset`
- `npm run export:targets`
- `npm run demo:runtime-e2e`
- `npm run observability:demo`
- `npm run release:package`
