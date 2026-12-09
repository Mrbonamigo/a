# AIPC Operator Quickstart

Generated: 2026-05-31T00:00:00.000Z
Policy context: mcp_tool_governance
Audience: Technical reviewer or operator running a local diligence/demo environment.
Purpose: Provide install, seed, run web/API, run demos, export packets, verify checksums and reset state instructions.

## Install and build

Audience: Operator

Install dependencies, compile TypeScript and run the full regression suite before demos.

Commands:
- `npm install`
- `npm run build`
- `npm test`

## Seed demo state

Audience: Operator

Generate deterministic local demo state before opening API/web demos.

Commands:
- `npm run seed:demo`

Paths:
- `.aipc-demo-state/seed-demo-summary.json`

## Run web/API and demos

Audience: Operator

Start API/web surfaces or generate static review artifacts depending on review mode.

Commands:
- `npm run dev:api`
- `npm run dev:web`
- `npm run demo:trilogy`
- `npm run onboarding:build`

## Verify and reset

Audience: Operator

Verify release package and clear demo-generated state when needed.

Commands:
- `npm run release:verify`
- `npm run docker:reset`

## Caveats
- Local demo commands are not a production deployment recipe.
- Docker smoke here validates package contracts and expected runtime profile artifacts; buyer infrastructure must be reviewed separately.
