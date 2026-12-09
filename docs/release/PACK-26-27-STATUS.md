# PACK-26/27 Status — AIPL Standard Ecosystem + Multi-Target Compiler Exports

Status: **complete / buyer-diligence ready**

## PACK-26 delivered

- Formal AIPL v1.0 specification.
- EBNF grammar.
- AST JSON schema.
- Security semantics, style guide, compatibility policy and RFC.
- AIPL language service with linting, formatting, symbols and ecosystem report.
- AIPL linter and formatter tool packages.
- VS Code syntax package for `.aipl` files.
- Six cookbook examples: finance, healthcare admin, support PII, browser SaaS, MCP governance and production code-agent access.

## PACK-27 delivered

- Compiler target registry.
- `aipc export` CLI command.
- Runtime JSON export.
- OPA/Rego bundle metadata and source maps.
- Cedar policy set review export.
- MCP policy gateway export.
- Kubernetes admission bundle source maps and metadata.
- Microsoft AGT-style neutral export format with explicit non-certification guardrails.

## Commands

```bash
npm run aipl:lint
npm run aipl:format
npm run aipl:language-report
npm run export:targets
npm run test:language
npm run test:interop
npm test
```

## Validation

Latest local validation:

- `npm test`: 119/119 tests passing.
- `npm run aipl:lint`: passed with AIPL readiness score 100/100 on the MCP cookbook example.
- `npm run export:targets`: generated 6 compiler target artifact families.

## Buyer-visible outputs

- `docs/language/AIPL-SPEC-v1.0.md`
- `docs/language/grammar.ebnf`
- `docs/language/ast-schema.json`
- `docs/language/cookbook.md`
- `tools/vscode-aipl-syntax/`
- `release/language/aipl-language-ecosystem-report.json`
- `release/exports/sample-targets/`
- `docs/interop/target-matrix.md`
