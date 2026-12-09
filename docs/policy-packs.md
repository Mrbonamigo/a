# AIPC Policy Packs and Ecosystem Hooks

PACK-17 creates the first ecosystem hook for AIPC: installable, versioned and checksum-verified policy packs.

## CLI

```bash
aipc pack list --packs-dir packs
aipc pack install mcp-server-hardening --packs-dir packs
aipc pack verify packs/mcp-server-hardening
aipc pack remove mcp-server-hardening --packs-dir packs
aipc pack build packs/custom-pack
aipc pack publish-local packs/custom-pack --marketplace-dir .aipc-pack-marketplace
```

## Pack manifest

Each pack carries:

- `schemaVersion`
- `name`, `displayName`, `version`, `kind`, `description`
- framework mappings
- policies, tests, examples and exports
- compatibility metadata
- file checksums
- local-dev signature placeholder

## Built-in starter packs

- agentic-saas-basic
- external-email-agent
- finance-agent
- claims-agent
- hiring-ai
- credit-risk-ai
- support-agent-pii
- code-agent-prod-access
- browser-agent-enterprise
- mcp-server-hardening
- eu-ai-act-high-risk
- owasp-agentic-2026

## Boundary

Policy packs are starter governance artifacts. They make AIPC easier to adopt and review, but every pack still requires production review, environment-specific controls, and qualified legal/security interpretation where applicable.
