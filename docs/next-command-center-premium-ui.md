# AIPC Next Command Center Premium UI

## Release intent

This update adds a real React/Next.js command center in `apps/web`, while preserving the existing dependency-light static HTML generator used by release scripts.

The goal is not cosmetic polish. The UI is now a buyer-facing diligence surface that lets the product explain itself through persona-specific navigation, evidence posture, risk simulation, route contracts and guided scenarios.

## Core surfaces

- **Executive hero:** frames AIPC as Agent Governance as Code with strategic ceiling narrative.
- **Persona rail:** switches between CISO, Platform Engineering, Legal/Compliance, Buyer Viewer and Internal Reviewer.
- **Buyer-safe mode:** visibly locks guarded mutation surfaces and replaces unsafe actions with redacted review actions.
- **Risk radar:** animated command visualization for tool-call risk, approval bypass, PII retrieval and MCP controls.
- **Screen console:** each route explains what it proves, how to interpret it, data requirements and export artifacts.
- **Simulation controls:** premium sliders for redaction strength, blast-radius exposure and simulation load.
- **Governance stack:** language, compiler, runtime, evidence and handoff layers shown as a defensible product architecture.
- **Demo carousel:** guided scenario proof path across policy, plan, enforcement and evidence.
- **API console:** live route-contract JSON for buyer and technical reviewer confidence.

## Why Next.js was chosen

AIPC has outgrown a generated HTML preview. The current product depth deserves a real application layer that can evolve into an enterprise review cockpit without disturbing the CLI, compiler, runtime and evidence-room core.

## Run commands

From repository root:

```bash
npm run dev:web:next
npm run build:web:next
```

Or directly:

```bash
cd apps/web
npm install
npm run dev
```

## Important implementation note

The root TypeScript build remains green because the Next-specific `next-env.d.ts` and TSX app files are excluded from the root compiler and compiled only by the web app itself.
