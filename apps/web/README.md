# AIPC Premium Command Center, Next.js UI

This is the buyer-grade React/Next.js cockpit for AIPC.

It intentionally keeps the older static HTML command-center generator intact while adding a proper premium application surface for demos, buyer review and internal hard-polish.

## Run locally

```bash
cd apps/web
npm install
npm run dev
```

The app starts on port `4020` by default.

## Build static export

```bash
cd apps/web
npm install
npm run build
```

`next.config.mjs` uses `output: "export"`, so the distributable UI is emitted to `apps/web/out`.

## What this UI adds

- Next.js App Router implementation.
- React stateful cockpit, not generated static HTML.
- Persona switching for CISO, Platform Engineering, Legal/Compliance, Buyer Viewer and Internal Reviewer.
- Buyer-safe mode that hides guarded mutation surfaces.
- Motion-rich hero, route rail, risk radar, screen console, simulation sliders, proof score, scenario carousel and API contract console.
- Static demo data copied into `public/demo-data` for offline buyer inspection.
- Premium UI designed around the $1.2B strategic ceiling narrative and AIPC standard-setting thesis.

## Compatibility

The original TypeScript static command-center renderer remains available through the existing root scripts. New scripts were added at the repository root:

```bash
npm run dev:web:next
npm run build:web:next
npm run start:web:next
npm run export:web:next
```
