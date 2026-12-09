# Platform Engineering reviewer

Understand how AIPL changes move through validation, plan, apply, runtime decisions, drift detection, registry state and integration contracts.

## Reviewer questions
- What changes before a policy is applied?
- Which endpoint or adapter decides runtime action?
- How do rollback, drift and registry state stay inspectable?

## Route
command-center → policy-studio → plan-review → decision-explorer → registry → mcp-tools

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
  - Open Command Center: Navigates to the screen with persona-specific callouts enabled. (/command-center?persona=platform)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/command-center?persona=platform&ack=limitations)

### 2. Policy Studio
- Screen: policy-studio
- Proves: AIPL policy source can be opened, validated and compiled with diagnostics.
- Why this matters: Language and diagnostics are the moat, but only if reviewers can inspect them quickly.
- Inspect:
  - AIPL source
  - diagnostics
  - compile targets
  - known limitations
- Buttons/actions explained:
  - Validate: Runs parser/linter diagnostics without mutating policy state.
  - Compile: Builds target artifacts in demo mode; apply remains hidden for Buyer Viewer.
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Policy Studio: Navigates to the screen with persona-specific callouts enabled. (/policy-studio?persona=platform)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/policy-studio?persona=platform&ack=limitations)
  - Run validation: Runs AIPL validation and shows diagnostics without applying a policy. (POST /v1/policies/:name/validate)

### 3. Plan Review
- Screen: plan-review
- Proves: Policy changes can be reviewed before apply with risk/compliance deltas.
- Why this matters: Governed AI needs change management, not just runtime blocking.
- Inspect:
  - before state
  - after state
  - risk delta
  - rollback target
- Buttons/actions explained:
  - Compare: Shows before/after risk and compliance deltas.
  - Apply: Mutation action reserved for authorized technical roles.
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Plan Review: Navigates to the screen with persona-specific callouts enabled. (/plan-review?persona=platform)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/plan-review?persona=platform&ack=limitations)
  - Open latest plan: Shows semantic delta, risk delta, approval gates and rollback target. (GET /v1/plans/:id)

### 4. Decision Explorer
- Screen: decision-explorer
- Proves: Runtime decisions carry trace, policy hash, effect and approval state.
- Why this matters: Runtime trust depends on explainable decisions with durable identifiers.
- Inspect:
  - request ID
  - trace ID
  - policy version
  - final effect
  - approval status
- Buttons/actions explained:
  - Trace decision: Shows request ID, policy hash, final effect and approval status.
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Decision Explorer: Navigates to the screen with persona-specific callouts enabled. (/decision-explorer?persona=platform)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/decision-explorer?persona=platform&ack=limitations)

### 5. Registry
- Screen: registry
- Proves: Policy versions, promotion state, drift and rollback targets are visible.
- Why this matters: Transferability improves when policy lifecycle state is explicit.
- Inspect:
  - policy versions
  - promotion metadata
  - drift flags
  - rollback target
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Registry: Navigates to the screen with persona-specific callouts enabled. (/registry?persona=platform)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/registry?persona=platform&ack=limitations)

### 6. Mcp Tools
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
  - Open Mcp Tools: Navigates to the screen with persona-specific callouts enabled. (/mcp-tools?persona=platform)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/mcp-tools?persona=platform&ack=limitations)

## Completion checklist
- [ ] Reviewer opened each screen in the route.
- [ ] Reviewer ran at least one safe demo action.
- [ ] Reviewer exported one persona packet or evidence bundle.
- [ ] Reviewer acknowledged limitations and buyer-specific integration boundaries.

## Reset/replay
- Reset this onboarding flow: Clears local completion state and returns the reviewer to the first route screen.
