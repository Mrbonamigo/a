# AIPC Enterprise Deployment Runbook

Policy used for smoke/demo: **mcp_tool_governance**
Environment: **demo**

## Fresh boot

```bash
npm ci
npm run check
npm test
npm run demo:all
node dist/apps/cli/src/index.js enterprise-deployment examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/enterprise-deployment --stage production
```

## Docker demo

```bash
cp .artifacts/enterprise-deployment/.env.docker.example .env.docker.example
docker compose config
docker compose up --build
```

## Operational checks

- Confirm `GET /health` returns the expected policy name, version and stage.
- Run `aipc drift` before buyer review if any policy file changed.
- Export Evidence Room and Command Center artifacts after final policy compile.
- Preserve `smoke-summary.json` and final checksums in the buyer room.

## Shutdown

```bash
docker compose down
```
