# Battlecard: MCP gateways

**Classification:** private/data-room only

## Acknowledge strengths
- MCP gateways address a hot surface: tool-call mediation, server trust, schema handling, and agent-to-tool traffic.
- Gateway products can become operationally sticky because they sit directly in the call path.

## AIPC differentiation
- AIPC includes an executable MCP gateway but frames it as one surface in a larger governance lifecycle.
- The policy source, risk simulation, approval logic, ledger events, SIEM traces, and evidence exports live above the gateway.
- AIPC can emit MCP policy artifacts while also emitting OPA/Rego, Cedar, K8s admission, and runtime JSON outputs.

## Acquisition logic
- An MCP gateway company could acquire AIPC to move from mediation to policy lifecycle ownership.
- A broader platform buyer could use AIPC to prevent MCP governance from becoming isolated tool plumbing.

## Buyer proof path
- release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json
- docs/mcp-gateway-runtime.md
- docs/interop/target-matrix.md

## Do not say publicly
- Do not frame MCP gateways as trivial.
- Do not imply AIPC replaces every gateway feature.
- Do not expose internal gateway scenario details before controlled buyer review.

## Caveats
- MCP ecosystem behavior may change quickly; refresh technical comparisons before external use.
