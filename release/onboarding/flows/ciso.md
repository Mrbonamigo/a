# CISO / Security reviewer

Understand agent permissions, risky tool calls, fail-closed behavior, attack simulations and buyer-safe evidence without opening raw payloads.

## Reviewer questions
- Which agents can reach high-risk tools?
- What fails closed when policy or PDP state is unavailable?
- Can the product prove redacted evidence without leaking secrets?

## Route
command-center → agent-graph → mcp-tools → blast-radius → test-lab → evidence-room

## Steps
### 1. Command Center
- Screen: command-center
- Proves: AIPC has one navigable cockpit for posture, routes, demos and evidence state.
- Why this matters: The buyer sees a real operational surface instead of disconnected artifacts.
- Inspect:
  - posture summary
  - next best review path
  - persona selector
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Command Center: Navigates to the screen with persona-specific callouts enabled. (/command-center?persona=ciso)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/command-center?persona=ciso&ack=limitations)

### 2. Agent Graph
- Screen: agent-graph
- Proves: Agent permissions and tool/data/action paths are explainable as graph evidence.
- Why this matters: Security buyers think in attack paths, not only policy files.
- Inspect:
  - agents
  - tools
  - data sources
  - approval edges
  - evidence edges
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Agent Graph: Navigates to the screen with persona-specific callouts enabled. (/agent-graph?persona=ciso)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/agent-graph?persona=ciso&ack=limitations)
  - Inspect graph path: Follows agent to tool/data/action/evidence path with risk chips visible. (GET /v1/command-center/graph)

### 3. Mcp Tools
- Screen: mcp-tools
- Proves: Tool-call mediation can be simulated and recorded through executable MCP governance.
- Why this matters: MCP tool-call governance is a hot buyer surface and must feel executable.
- Inspect:
  - tool registry
  - risk classes
  - trust status
  - schema drift
- Buttons/actions explained:
  - Simulate call: Runs governed tool-call demo and returns allow, deny, approval_required or fail_closed.
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Mcp Tools: Navigates to the screen with persona-specific callouts enabled. (/mcp-tools?persona=ciso)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/mcp-tools?persona=ciso&ack=limitations)

### 4. Blast Radius
- Screen: blast-radius
- Proves: Agent change risk can be simulated and explained before runtime exposure.
- Why this matters: Risk simulation makes policy changes reviewable before damage happens.
- Inspect:
  - affected tools
  - data exposure
  - approval friction
  - residual risk
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Blast Radius: Navigates to the screen with persona-specific callouts enabled. (/blast-radius?persona=ciso)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/blast-radius?persona=ciso&ack=limitations)

### 5. Test Lab
- Screen: test-lab
- Proves: Tests and adversarial scenarios back buyer-facing claims.
- Why this matters: Claims become stronger when tests and adversarial fixtures sit behind them.
- Inspect:
  - policy tests
  - attack scenarios
  - golden outputs
  - test summary
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Test Lab: Navigates to the screen with persona-specific callouts enabled. (/test-lab?persona=ciso)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/test-lab?persona=ciso&ack=limitations)
  - Export buyer-safe packet: Creates redacted packet with checksum, persona and missing-evidence count. (POST /v1/evidence/export)

### 6. Evidence Room
- Screen: evidence-room
- Proves: Reviewer-facing exports can be produced with redaction and checksums.
- Why this matters: M&A review needs packets that travel without founder narration.
- Inspect:
  - persona packets
  - redaction profile
  - checksums
  - missing evidence count
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Evidence Room: Navigates to the screen with persona-specific callouts enabled. (/evidence-room?persona=ciso)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/evidence-room?persona=ciso&ack=limitations)
  - Export buyer-safe packet: Creates redacted packet with checksum, persona and missing-evidence count. (POST /v1/evidence/export)

## Completion checklist
- [ ] Reviewer opened each screen in the route.
- [ ] Reviewer ran at least one safe demo action.
- [ ] Reviewer exported one persona packet or evidence bundle.
- [ ] Reviewer acknowledged limitations and buyer-specific integration boundaries.

## Reset/replay
- Reset this onboarding flow: Clears local completion state and returns the reviewer to the first route screen.
