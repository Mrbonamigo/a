# Legal / Compliance reviewer

Understand how AIPC separates technical evidence, compliance mappings, limitation notes and redacted buyer exports.

## Reviewer questions
- Which controls are supported by evidence?
- Which claims remain limitations rather than legal conclusions?
- Which exports are safe for non-technical review?

## Route
command-center → compliance-matrix → decision-explorer → evidence-room → registry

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
  - Open Command Center: Navigates to the screen with persona-specific callouts enabled. (/command-center?persona=legal)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/command-center?persona=legal&ack=limitations)

### 2. Compliance Matrix
- Screen: compliance-matrix
- Proves: Controls and evidence are mapped without pretending to be certification.
- Why this matters: Compliance confidence improves when evidence and gaps are both visible.
- Inspect:
  - framework mapping
  - covered controls
  - gaps
  - evidence references
- Buttons/actions explained:
  - Open evidence: Shows generated proof artifacts and checksums for this screen.
  - Show limitation: Explains what is demo-ready, integration-ready or buyer-specific.
- Safe actions:
  - Open Compliance Matrix: Navigates to the screen with persona-specific callouts enabled. (/compliance-matrix?persona=legal)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/compliance-matrix?persona=legal&ack=limitations)
  - Export buyer-safe packet: Creates redacted packet with checksum, persona and missing-evidence count. (POST /v1/evidence/export)

### 3. Decision Explorer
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
  - Open Decision Explorer: Navigates to the screen with persona-specific callouts enabled. (/decision-explorer?persona=legal)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/decision-explorer?persona=legal&ack=limitations)

### 4. Evidence Room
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
  - Open Evidence Room: Navigates to the screen with persona-specific callouts enabled. (/evidence-room?persona=legal)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/evidence-room?persona=legal&ack=limitations)
  - Export buyer-safe packet: Creates redacted packet with checksum, persona and missing-evidence count. (POST /v1/evidence/export)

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
  - Open Registry: Navigates to the screen with persona-specific callouts enabled. (/registry?persona=legal)
  - Acknowledge boundary note: Confirms the reviewer saw demo/integration/certification limitations before export. (/registry?persona=legal&ack=limitations)

## Completion checklist
- [ ] Reviewer opened each screen in the route.
- [ ] Reviewer ran at least one safe demo action.
- [ ] Reviewer exported one persona packet or evidence bundle.
- [ ] Reviewer acknowledged limitations and buyer-specific integration boundaries.

## Reset/replay
- Reset this onboarding flow: Clears local completion state and returns the reviewer to the first route screen.
