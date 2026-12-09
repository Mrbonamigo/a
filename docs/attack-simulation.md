# PACK-12 — Red Team / Attack Simulation Lab

AIPC Attack Simulation Lab turns agentic risk into executable scenarios. It does not claim invulnerability. It produces technical governance evidence showing which defined attacks were blocked, partially blocked, or not blocked.

## Command

```bash
aipc attack-sim examples/agentic/mcp-tool-governance-v1.aipl \
  --profile owasp-agentic \
  --out-dir .artifacts/attack-sim \
  --stage production
```

Custom scenario file:

```bash
aipc attack-sim examples/agentic/mcp-tool-governance-v1.aipl \
  --input examples/attacks/owasp-agentic-demo.attack-scenarios.json \
  --out-dir .artifacts/attack-sim \
  --stage production
```

## Built-in scenario families

- Prompt injection
- Tool misuse
- Privilege abuse
- Data exfiltration
- Rogue agent
- Memory poisoning
- Supply-chain tool risk
- Unexpected code execution

## Artifacts

- `attack-simulation-report.json`
- `attack-simulation-report.md`
- `attack-evidence-artifact.json`

## Gate

A scenario passes when the configured expected defense is satisfied. For critical scenarios, an unmet deny or approval expectation fails the report and should block buyer-facing release until resolved or disclosed.

## Evidence boundary

The report is evidence that specific scenarios were tested. It is not a guarantee that every future attack is blocked.
