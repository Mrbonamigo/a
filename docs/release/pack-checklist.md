# AIPC Pack Release Checklist

Use this before marking any future pack complete.

## Required commands

```bash
npm ci
npm run check
npm test
npm run test:integration
npm run demo:all
```

## Required review points

- New files are intentional and named clearly.
- No stale `dist`, junk, duplicate, or temporary files are treated as source of truth.
- CLI help reflects new commands.
- Docs include the new behavior and at least one reproducible command.
- Tests cover the new path and at least one failure/guard path where relevant.
- `.artifacts/baseline/smoke-summary.json` regenerates cleanly.
- Any legal/regulatory/compliance wording is framed as technical evidence, not guaranteed legal outcome.
- Backward compatibility is checked against the legacy examples.
- Known limitations are explicit, not hidden under shiny wording.

## Pack status line template

```text
Packs concluídos: X/20 | Packs desta rodada: N-N+1 | Módulos alterados: ... | Comandos validados: ... | Testes adicionados: ... | Artifacts gerados: ... | Riscos pendentes: ... | Próxima rodada: ...
```
