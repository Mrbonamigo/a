# AIPL Cookbook

This cookbook gives buyer-review examples that compile under AIPL v1.0 and demonstrate why the language is broader than an allow/deny runtime rule file.

## Included examples

| Example | Path | Purpose |
|---|---|---|
| Finance transfer | `examples/language-cookbook/finance-transfer-standard.aipl` | Dual approval, audit, max risk, payment governance |
| Healthcare admin | `examples/language-cookbook/healthcare-admin-standard.aipl` | PHI/restricted data access and evidence review |
| Support PII | `examples/language-cookbook/support-pii-standard.aipl` | PII export denial and redaction-aware support agent |
| Browser SaaS agent | `examples/language-cookbook/browser-saas-standard.aipl` | Browser automation with scoped SaaS actions |
| MCP governance | `examples/language-cookbook/mcp-governance-standard.aipl` | Tool-call mediation and code-exec denial |
| Code agent production access | `examples/language-cookbook/code-agent-prod-access-standard.aipl` | Production change control and rollback evidence |

## Review path

1. Run `npm run aipl:lint`.
2. Run `npm run aipl:format`.
3. Run `npm run export:targets`.
4. Inspect source maps in `release/exports/sample-targets`.
