# AIPL Language Ecosystem Report

Components: 8

- **formal-spec** (documented) — docs/language/AIPL-SPEC-v1.0.md: Makes the DSL reviewable as a language rather than a private syntax.
- **ebnf-grammar** (documented) — docs/language/grammar.ebnf: Allows technical reviewers to inspect parse boundaries and compatibility.
- **ast-schema** (documented) — docs/language/ast-schema.json: Provides a stable machine-readable contract for integrations.
- **linter** (implemented) — tools/aipl-linter: Turns language quality into deterministic diagnostics.
- **formatter** (implemented) — tools/aipl-formatter: Supports code review, source diffs, and standardization posture.
- **language-service** (implemented) — packages/aipl-language-service: Centralizes symbols, formatting, diagnostics, and readiness scoring.
- **vscode-syntax** (packaged) — tools/vscode-aipl-syntax: Gives reviewers and buyer engineers a recognizable developer experience.
- **cookbook** (documented) — docs/language/cookbook.md: Shows repeatable use cases across finance, healthcare admin, support PII, SaaS/browser agents, MCP, and code agents.
