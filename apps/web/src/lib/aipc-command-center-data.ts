export const commandCenterModel = {
  "schemaVersion": "aipc.command-center.v1",
  "generatedAt": "2026-05-30T23:59:22.486Z",
  "policy": {
    "policyName": "mcp_tool_governance",
    "policyVersion": "1.0.0",
    "stage": "production",
    "headline": "mcp_tool_governance governs 1 agent(s), 3 tool(s), and 3 action surface(s) in production."
  },
  "posture": {
    "summary": "1 agents, 3 tools, 0 risk paths and 17 compliance checks are available for buyer-grade review.",
    "riskLevel": "medium",
    "compliancePosture": "moderate",
    "evidenceReadiness": "incomplete"
  },
  "metrics": [
    {
      "id": "agents",
      "label": "Agents",
      "value": 1,
      "meaning": "Declared operational agent identities available for governance.",
      "tone": "neutral"
    },
    {
      "id": "tools",
      "label": "Tools",
      "value": 3,
      "meaning": "Action surfaces connected to agents.",
      "tone": "good"
    },
    {
      "id": "risk_paths",
      "label": "Risk Paths",
      "value": 0,
      "meaning": "Paths needing review because they touch sensitive or external surfaces.",
      "tone": "good"
    },
    {
      "id": "compliance",
      "label": "Compliance",
      "value": "moderate",
      "meaning": "8 covered controls out of 17.",
      "tone": "warning"
    },
    {
      "id": "blast_radius",
      "label": "Blast Radius",
      "value": "medium",
      "meaning": "Score 44 from explainable dimensions.",
      "tone": "good"
    },
    {
      "id": "diagnostics",
      "label": "Diagnostics",
      "value": 1,
      "meaning": "Compiler diagnostics available for review.",
      "tone": "good"
    },
    {
      "id": "evidence",
      "label": "Evidence",
      "value": "incomplete",
      "meaning": "Evidence-room readiness based on generated artifacts.",
      "tone": "danger"
    },
    {
      "id": "screens",
      "label": "Screens",
      "value": 12,
      "meaning": "Buyer-grade Command Center surfaces specified.",
      "tone": "good"
    }
  ],
  "screens": [
    {
      "id": "command_center",
      "title": "Command Center",
      "route": "/",
      "proves": "Shows the control tower: policies, agents, tools, risk posture, drift, incidents and evidence readiness.",
      "howToInterpret": "Use it as the 90-second buyer orientation. Red/amber metrics decide which deep screen to open next.",
      "primaryActions": [
        "Open guided demo",
        "Generate buyer packet",
        "Review critical paths"
      ],
      "exportArtifacts": [
        "command-center-model.json",
        "buyer-summary-packet.md"
      ],
      "dataRequirements": [
        "policy summaries",
        "risk posture",
        "evidence readiness"
      ],
      "emptyState": "Import a policy or load demo seed data to populate the control tower.",
      "buyerModeSafe": true
    },
    {
      "id": "policy_studio",
      "title": "Policy Studio",
      "route": "/policy-studio",
      "proves": "Shows that AIPL source compiles into diagnostics, manifest, graph, runtime config and compliance metadata.",
      "howToInterpret": "Start with diagnostics, then preview manifest/graph/Rego outputs before plan/apply.",
      "primaryActions": [
        "Compile source",
        "Run migration",
        "Open plan preview"
      ],
      "exportArtifacts": [
        "manifest.json",
        "compile-report.json",
        "policy.rego"
      ],
      "dataRequirements": [
        "policy source",
        "compiler diagnostics"
      ],
      "emptyState": "Load an AIPL file to begin editing.",
      "buyerModeSafe": false
    },
    {
      "id": "agent_graph",
      "title": "Agent Graph",
      "route": "/agent-graph",
      "proves": "Proves agent \u2192 tool \u2192 data/action \u2192 approval/evidence relationships visually.",
      "howToInterpret": "Follow critical risk paths first, then inspect missing approval/no evidence paths.",
      "primaryActions": [
        "Filter critical paths",
        "Export graph",
        "Open blast radius"
      ],
      "exportArtifacts": [
        "graph.json",
        "graph.mmd",
        "graph-risk-review.md"
      ],
      "dataRequirements": [
        "permission graph"
      ],
      "emptyState": "Compile a policy with agentic blocks to render graph nodes.",
      "buyerModeSafe": true
    },
    {
      "id": "plan_review",
      "title": "Plan Review",
      "route": "/plan-review",
      "proves": "Proves changes are reviewed before apply with semantic, compliance, graph and blast deltas.",
      "howToInterpret": "Blockers matter more than raw change count. Expansion of scope and approval removal should be treated as high-risk.",
      "primaryActions": [
        "Approve plan",
        "Reject plan",
        "Export summary"
      ],
      "exportArtifacts": [
        "plan.json",
        "plan-summary.md",
        "plan-risk-delta.json"
      ],
      "dataRequirements": [
        "plan artifact",
        "current state"
      ],
      "emptyState": "Create a plan against local state to review changes.",
      "buyerModeSafe": false
    },
    {
      "id": "blast_radius",
      "title": "Blast Radius",
      "route": "/blast-radius",
      "proves": "Turns agent permissions into explainable operational exposure.",
      "howToInterpret": "Review the score, worst-case path and contributing factors before deciding whether controls are sufficient.",
      "primaryActions": [
        "Run scenario",
        "Compare delta",
        "Export report"
      ],
      "exportArtifacts": [
        "blast-radius-report.json",
        "blast-radius-report.md"
      ],
      "dataRequirements": [
        "manifest",
        "graph",
        "scenario"
      ],
      "emptyState": "Select a scenario fixture or create one manually.",
      "buyerModeSafe": true
    },
    {
      "id": "compliance_matrix",
      "title": "Compliance Matrix",
      "route": "/compliance",
      "proves": "Maps technical controls, gaps, evidence requirements and remediation across frameworks.",
      "howToInterpret": "Treat this as technical governance evidence, not a legal conclusion.",
      "primaryActions": [
        "Filter gaps",
        "Export legal packet",
        "Open evidence room"
      ],
      "exportArtifacts": [
        "compliance-matrix.json",
        "compliance-library-report.md"
      ],
      "dataRequirements": [
        "compliance report",
        "framework packs"
      ],
      "emptyState": "Generate compliance library artifacts first.",
      "buyerModeSafe": true
    },
    {
      "id": "decision_explorer",
      "title": "Decision Explorer",
      "route": "/decisions",
      "proves": "Shows runtime decisions, final effects, traces, approvals, policy hashes and ledger links.",
      "howToInterpret": "A denied action with a strong explanation is positive evidence, not a product failure.",
      "primaryActions": [
        "Replay trace",
        "Export decision",
        "Record ledger event"
      ],
      "exportArtifacts": [
        "decision-trace.json",
        "ledger-event.json"
      ],
      "dataRequirements": [
        "runtime input",
        "manifest"
      ],
      "emptyState": "Run a decision sample to populate traces.",
      "buyerModeSafe": false
    },
    {
      "id": "incident_reconstruction",
      "title": "Incident Reconstruction",
      "route": "/incidents",
      "proves": "Rebuilds timeline, accountability map, control failure matrix and evidence packet.",
      "howToInterpret": "Look for control failure reason and whether remediation is accepted.",
      "primaryActions": [
        "Open incident",
        "Reconstruct",
        "Export legal packet"
      ],
      "exportArtifacts": [
        "incident-reconstruction.json",
        "buyer-legal-review-packet.md"
      ],
      "dataRequirements": [
        "ledger events",
        "incident id"
      ],
      "emptyState": "Record and open an incident to reconstruct it.",
      "buyerModeSafe": false
    },
    {
      "id": "evidence_room",
      "title": "Evidence Room",
      "route": "/evidence-room",
      "proves": "Packages buyer, CISO, legal, platform and regulator packets from generated artifacts.",
      "howToInterpret": "The completeness score tells whether the room is buyer-facing or still internal preview.",
      "primaryActions": [
        "Generate packets",
        "Open offline HTML",
        "Export persona packet"
      ],
      "exportArtifacts": [
        "evidence-room-manifest.json",
        "offline-review.html"
      ],
      "dataRequirements": [
        "compiled artifacts",
        "optional tests/ledger/attacks"
      ],
      "emptyState": "Generate an evidence-room bundle.",
      "buyerModeSafe": true
    },
    {
      "id": "registry",
      "title": "Registry",
      "route": "/registry",
      "proves": "Shows versions, stages, promotions, rollbacks, drift and suspension records.",
      "howToInterpret": "Review current version, previous version and promotion metadata before trusting runtime state.",
      "primaryActions": [
        "Inspect version",
        "Promote",
        "Rollback"
      ],
      "exportArtifacts": [
        "registry-index.json",
        "governance-report.json"
      ],
      "dataRequirements": [
        "registry state"
      ],
      "emptyState": "Register or apply a policy to populate registry state.",
      "buyerModeSafe": false
    },
    {
      "id": "test_lab",
      "title": "Test Lab",
      "route": "/test-lab",
      "proves": "Proves policies have tests, coverage, regression and attack simulation outputs.",
      "howToInterpret": "Coverage should include deny, approval, risky path and evidence cases, not only happy paths.",
      "primaryActions": [
        "Run tests",
        "Run attack sim",
        "Export evidence"
      ],
      "exportArtifacts": [
        "policy-test-report.md",
        "attack-simulation-report.md"
      ],
      "dataRequirements": [
        "test suite",
        "attack profile"
      ],
      "emptyState": "Attach a policy test suite or attack scenario file.",
      "buyerModeSafe": true
    },
    {
      "id": "mcp_tools",
      "title": "MCP Tools",
      "route": "/mcp-tools",
      "proves": "Govern tool discovery and tool calls before agent execution.",
      "howToInterpret": "Unknown servers and code/data-export tools should require explicit trust or approval.",
      "primaryActions": [
        "Classify tools",
        "Govern call",
        "Open ledger events"
      ],
      "exportArtifacts": [
        "mcp-tool-catalog.json",
        "mcp-tool-governance-result.json"
      ],
      "dataRequirements": [
        "MCP tool call request",
        "trust config"
      ],
      "emptyState": "Load an MCP tool call sample to evaluate gateway behavior.",
      "buyerModeSafe": true
    }
  ],
  "apiRoutes": [
    {
      "method": "GET",
      "path": "/v1/policies",
      "screen": "command_center",
      "purpose": "List imported policies and posture summaries.",
      "responseContract": "PolicyListResponse"
    },
    {
      "method": "POST",
      "path": "/v1/policies/:name/compile",
      "screen": "policy_studio",
      "purpose": "Compile AIPL source and return manifest, diagnostics and UI metadata.",
      "responseContract": "CompileResponse"
    },
    {
      "method": "POST",
      "path": "/v1/policies/:name/plan",
      "screen": "plan_review",
      "purpose": "Create plan artifact against current state.",
      "responseContract": "PlanReviewResponse"
    },
    {
      "method": "POST",
      "path": "/v1/plans/:id/apply",
      "screen": "plan_review",
      "purpose": "Apply approved plan and write ledger/state event.",
      "responseContract": "ApplyResponse"
    },
    {
      "method": "GET",
      "path": "/v1/policies/:name/graph",
      "screen": "agent_graph",
      "purpose": "Fetch agent permission graph and visual exports.",
      "responseContract": "GraphApiResponse"
    },
    {
      "method": "POST",
      "path": "/v1/policies/:name/blast-radius",
      "screen": "blast_radius",
      "purpose": "Run explainable blast-radius scenario.",
      "responseContract": "BlastRadiusApiResponse"
    },
    {
      "method": "POST",
      "path": "/v1/decide",
      "screen": "decision_explorer",
      "purpose": "Evaluate runtime decision before action.",
      "responseContract": "DecisionTrace"
    },
    {
      "method": "GET",
      "path": "/v1/compliance/:policyName",
      "screen": "compliance_matrix",
      "purpose": "Return compliance matrix, gaps and evidence requirements.",
      "responseContract": "ComplianceMatrixResponse"
    },
    {
      "method": "POST",
      "path": "/v1/tests/run",
      "screen": "test_lab",
      "purpose": "Run policy test suite and return coverage/golden traces.",
      "responseContract": "PolicyTestRun"
    },
    {
      "method": "POST",
      "path": "/v1/attack-sim/run",
      "screen": "test_lab",
      "purpose": "Run attack simulation profile.",
      "responseContract": "AttackSimulationReport"
    },
    {
      "method": "GET",
      "path": "/v1/mcp/tools",
      "screen": "mcp_tools",
      "purpose": "List discovered/governed MCP tools and trust status.",
      "responseContract": "McpToolCatalog"
    },
    {
      "method": "POST",
      "path": "/v1/mcp/tool-call",
      "screen": "mcp_tools",
      "purpose": "Govern MCP tool call before execution.",
      "responseContract": "McpToolGovernanceResult"
    },
    {
      "method": "POST",
      "path": "/v1/evidence/bundles",
      "screen": "evidence_room",
      "purpose": "Generate evidence room and persona packets.",
      "responseContract": "EvidenceRoomBundle"
    },
    {
      "method": "POST",
      "path": "/v1/incidents/:id/reconstruct",
      "screen": "incident_reconstruction",
      "purpose": "Reconstruct incident timeline and evidence packet.",
      "responseContract": "IncidentReconstructionReport"
    }
  ],
  "demoScenarios": [
    {
      "id": "external-email-agent",
      "title": "External Email Agent Governance",
      "persona": "CISO",
      "problem": "An agent can draft or send external messages and may leak sensitive context.",
      "policy": "mcp_tool_governance declares allowed and forbidden external communication actions.",
      "plan": "Plan review shows approval/evidence changes before apply.",
      "enforcement": "PDP/MCP blocks dangerous send actions unless policy and approval allow them.",
      "evidence": "Decision trace, graph risk path, blast-radius report and ledger event prove the control.",
      "exportNext": "ciso-packet.md"
    },
    {
      "id": "finance-approval-agent",
      "title": "Finance Approval Agent",
      "persona": "Product AI Owner",
      "problem": "A finance agent touches high-impact recommendations and needs dual-control governance.",
      "policy": "mcp_tool_governance maps financial actions to approval and audit requirements.",
      "plan": "Plan exposes scope expansion and approval changes.",
      "enforcement": "Runtime denies release actions or requires approval before execution.",
      "evidence": "Policy tests and blast-radius report show residual risk.",
      "exportNext": "buyer-summary-packet.md"
    },
    {
      "id": "support-pii-agent",
      "title": "Support PII Agent",
      "persona": "Legal",
      "problem": "Support agents can touch customer PII and create retention/redaction questions.",
      "policy": "mcp_tool_governance connects data classification and evidence policies.",
      "plan": "Compliance delta highlights gained/lost controls.",
      "enforcement": "Decision traces include redaction-ready metadata.",
      "evidence": "Compliance matrix and legal packet document gaps and limitations.",
      "exportNext": "legal-compliance-packet.md"
    },
    {
      "id": "mcp-tool-agent",
      "title": "MCP Tool Call Governance",
      "persona": "Platform Engineering",
      "problem": "Agentic tools are discovered dynamically and their schemas may be untrusted.",
      "policy": "mcp_tool_governance governs tool risk categories and allowlist trust.",
      "plan": "Plan shows new runtime surfaces.",
      "enforcement": "MCP gateway classifies and blocks or escalates risky calls.",
      "evidence": "MCP result, ledger events and attack simulation become review artifacts.",
      "exportNext": "platform-engineering-packet.md"
    },
    {
      "id": "browser-saas-agent",
      "title": "Browser/SaaS Agent Diligence",
      "persona": "Buyer",
      "problem": "Browser agents can perform chained actions across SaaS surfaces.",
      "policy": "mcp_tool_governance describes forbidden actions, approvals and evidence boundaries.",
      "plan": "Blast delta explains exposure change before deployment.",
      "enforcement": "Runtime hooks and OTel traces preserve decision context.",
      "evidence": "Offline evidence room gives buyer a self-guided review path.",
      "exportNext": "offline-review.html"
    }
  ],
  "onboardingCards": [
    {
      "persona": "CISO",
      "startScreen": "agent_graph",
      "goal": "Understand what agents can do and which paths are risky.",
      "firstThreeClicks": [
        "Open Agent Graph",
        "Filter critical risk paths",
        "Export graph-risk-review.md"
      ]
    },
    {
      "persona": "Legal/Compliance",
      "startScreen": "compliance_matrix",
      "goal": "Review technical evidence, mappings and limitation notes.",
      "firstThreeClicks": [
        "Open Compliance Matrix",
        "Filter gaps",
        "Generate legal packet"
      ]
    },
    {
      "persona": "Platform Engineering",
      "startScreen": "policy_studio",
      "goal": "Validate integration contracts and runtime surfaces.",
      "firstThreeClicks": [
        "Open Policy Studio",
        "Compile source",
        "Open runtime fabric contract"
      ]
    },
    {
      "persona": "Product AI Owner",
      "startScreen": "plan_review",
      "goal": "Review safe rollout impact before production changes.",
      "firstThreeClicks": [
        "Open Plan Review",
        "Inspect blockers",
        "Approve or reject plan"
      ]
    },
    {
      "persona": "Buyer/Diligence",
      "startScreen": "evidence_room",
      "goal": "Walk the product evidence without founder narration.",
      "firstThreeClicks": [
        "Open Evidence Room",
        "Read buyer summary",
        "Open offline-review.html"
      ]
    }
  ]
} as const;

export const commandCenterBundle = {
  "schemaVersion": "aipc.command-center-web-app.v1",
  "generatedAt": "2026-05-30T23:59:22.486Z",
  "appKind": "buyer-grade-static-control-center",
  "policyName": "mcp_tool_governance",
  "policyVersion": "1.0.0",
  "routes": [
    {
      "id": "command_center",
      "route": "/",
      "title": "Command Center",
      "personaPrimary": [
        "ciso",
        "platform_engineering",
        "legal_compliance",
        "buyer_viewer",
        "founder_internal"
      ],
      "proves": "Shows the control tower: policies, agents, tools, risk posture, drift, incidents and evidence readiness.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/command-center",
      "safeDemoActions": [
        "Open guided demo",
        "Generate buyer packet",
        "Review critical paths"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Import a policy or load demo seed data to populate the control tower."
    },
    {
      "id": "policy_studio",
      "route": "/policy-studio",
      "title": "Policy Studio",
      "personaPrimary": [
        "platform_engineering",
        "founder_internal"
      ],
      "proves": "Shows that AIPL source compiles into diagnostics, manifest, graph, runtime config and compliance metadata.",
      "buyerModeSafe": false,
      "dataBinding": "artifact-adapter",
      "apiPath": "/v1/policies/:name/compile",
      "safeDemoActions": [
        "Compile source",
        "Run migration",
        "Open plan preview"
      ],
      "hiddenInBuyerMode": [
        "mutation actions",
        "raw runtime payloads",
        "unredacted prompts",
        "state-changing buttons"
      ],
      "emptyState": "Load an AIPL file to begin editing."
    },
    {
      "id": "agent_graph",
      "route": "/agent-graph",
      "title": "Agent Graph",
      "personaPrimary": [
        "ciso",
        "platform_engineering",
        "buyer_viewer"
      ],
      "proves": "Proves agent \u2192 tool \u2192 data/action \u2192 approval/evidence relationships visually.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/policies/:name/graph",
      "safeDemoActions": [
        "Filter critical paths",
        "Export graph",
        "Open blast radius"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Compile a policy with agentic blocks to render graph nodes."
    },
    {
      "id": "plan_review",
      "route": "/plan-review",
      "title": "Plan Review",
      "personaPrimary": [
        "platform_engineering",
        "founder_internal"
      ],
      "proves": "Proves changes are reviewed before apply with semantic, compliance, graph and blast deltas.",
      "buyerModeSafe": false,
      "dataBinding": "artifact-adapter",
      "apiPath": "/v1/policies/:name/plan",
      "safeDemoActions": [
        "Export summary"
      ],
      "hiddenInBuyerMode": [
        "mutation actions",
        "raw runtime payloads",
        "unredacted prompts",
        "state-changing buttons"
      ],
      "emptyState": "Create a plan against local state to review changes."
    },
    {
      "id": "blast_radius",
      "route": "/blast-radius",
      "title": "Blast Radius",
      "personaPrimary": [
        "ciso",
        "platform_engineering",
        "buyer_viewer"
      ],
      "proves": "Turns agent permissions into explainable operational exposure.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/policies/:name/blast-radius",
      "safeDemoActions": [
        "Run scenario",
        "Compare delta",
        "Export report"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Select a scenario fixture or create one manually."
    },
    {
      "id": "compliance_matrix",
      "route": "/compliance",
      "title": "Compliance Matrix",
      "personaPrimary": [
        "legal_compliance",
        "ciso",
        "buyer_viewer"
      ],
      "proves": "Maps technical controls, gaps, evidence requirements and remediation across frameworks.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/compliance/:policyName",
      "safeDemoActions": [
        "Filter gaps",
        "Export legal packet",
        "Open evidence room"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Generate compliance library artifacts first."
    },
    {
      "id": "decision_explorer",
      "route": "/decisions",
      "title": "Decision Explorer",
      "personaPrimary": [
        "ciso",
        "platform_engineering",
        "founder_internal"
      ],
      "proves": "Shows runtime decisions, final effects, traces, approvals, policy hashes and ledger links.",
      "buyerModeSafe": false,
      "dataBinding": "artifact-adapter",
      "apiPath": "/v1/decide",
      "safeDemoActions": [
        "Replay trace",
        "Export decision"
      ],
      "hiddenInBuyerMode": [
        "mutation actions",
        "raw runtime payloads",
        "unredacted prompts",
        "state-changing buttons"
      ],
      "emptyState": "Run a decision sample to populate traces."
    },
    {
      "id": "incident_reconstruction",
      "route": "/incidents",
      "title": "Incident Reconstruction",
      "personaPrimary": [
        "legal_compliance",
        "ciso",
        "founder_internal"
      ],
      "proves": "Rebuilds timeline, accountability map, control failure matrix and evidence packet.",
      "buyerModeSafe": false,
      "dataBinding": "artifact-adapter",
      "apiPath": "/v1/incidents/:id/reconstruct",
      "safeDemoActions": [
        "Open incident",
        "Reconstruct",
        "Export legal packet"
      ],
      "hiddenInBuyerMode": [
        "mutation actions",
        "raw runtime payloads",
        "unredacted prompts",
        "state-changing buttons"
      ],
      "emptyState": "Record and open an incident to reconstruct it."
    },
    {
      "id": "evidence_room",
      "route": "/evidence-room",
      "title": "Evidence Room",
      "personaPrimary": [
        "legal_compliance",
        "ciso",
        "platform_engineering",
        "buyer_viewer"
      ],
      "proves": "Packages buyer, CISO, legal, platform and regulator packets from generated artifacts.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/evidence/bundles",
      "safeDemoActions": [
        "Generate packets",
        "Open offline HTML",
        "Export persona packet"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Generate an evidence-room bundle."
    },
    {
      "id": "registry",
      "route": "/registry",
      "title": "Registry",
      "personaPrimary": [
        "platform_engineering",
        "founder_internal"
      ],
      "proves": "Shows versions, stages, promotions, rollbacks, drift and suspension records.",
      "buyerModeSafe": false,
      "dataBinding": "artifact-adapter",
      "apiPath": "/v1/registry",
      "safeDemoActions": [
        "Inspect version"
      ],
      "hiddenInBuyerMode": [
        "mutation actions",
        "raw runtime payloads",
        "unredacted prompts",
        "state-changing buttons"
      ],
      "emptyState": "Register or apply a policy to populate registry state."
    },
    {
      "id": "test_lab",
      "route": "/test-lab",
      "title": "Test Lab",
      "personaPrimary": [
        "platform_engineering",
        "ciso"
      ],
      "proves": "Proves policies have tests, coverage, regression and attack simulation outputs.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/tests/run",
      "safeDemoActions": [
        "Run tests",
        "Run attack sim",
        "Export evidence"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Attach a policy test suite or attack scenario file."
    },
    {
      "id": "mcp_tools",
      "route": "/mcp-tools",
      "title": "MCP Tools",
      "personaPrimary": [
        "platform_engineering",
        "ciso",
        "buyer_viewer"
      ],
      "proves": "Govern tool discovery and tool calls before agent execution.",
      "buyerModeSafe": true,
      "dataBinding": "api",
      "apiPath": "/v1/mcp/tool-call",
      "safeDemoActions": [
        "Classify tools",
        "Govern call",
        "Open ledger events"
      ],
      "hiddenInBuyerMode": [],
      "emptyState": "Load an MCP tool call sample to evaluate gateway behavior."
    }
  ],
  "personaModes": [
    {
      "id": "ciso",
      "label": "CISO",
      "purpose": "Review risky agent paths, MCP tool-call controls, security posture and evidence exports.",
      "defaultRoute": "/agent-graph",
      "canMutateState": false
    },
    {
      "id": "platform_engineering",
      "label": "Platform Engineering",
      "purpose": "Inspect AIPL compile, plan/apply safety, runtime surfaces and API contracts.",
      "defaultRoute": "/policy-studio",
      "canMutateState": true
    },
    {
      "id": "legal_compliance",
      "label": "Legal / Compliance",
      "purpose": "Review mappings, limitation language, redaction and proof packets.",
      "defaultRoute": "/compliance",
      "canMutateState": false
    },
    {
      "id": "buyer_viewer",
      "label": "Buyer Viewer",
      "purpose": "Click through value proof without raw secrets, prompts or state mutation.",
      "defaultRoute": "/evidence-room",
      "canMutateState": false
    },
    {
      "id": "founder_internal",
      "label": "Internal Reviewer",
      "purpose": "Run full demo, validate release readiness and inspect non-public artifacts.",
      "defaultRoute": "/",
      "canMutateState": true
    }
  ],
  "apiBinding": {
    "basePath": "/v1",
    "primaryEndpoints": [
      "GET /v1/policies",
      "POST /v1/policies/:name/compile",
      "POST /v1/policies/:name/plan",
      "POST /v1/plans/:id/apply",
      "GET /v1/policies/:name/graph",
      "POST /v1/policies/:name/blast-radius",
      "POST /v1/decide",
      "GET /v1/compliance/:policyName",
      "POST /v1/tests/run",
      "POST /v1/attack-sim/run",
      "GET /v1/mcp/tools",
      "POST /v1/mcp/tool-call",
      "POST /v1/evidence/bundles",
      "POST /v1/incidents/:id/reconstruct"
    ],
    "fallback": "documented-demo-artifacts"
  },
  "buyerSafetyReport": {
    "buyerVisibleRoutes": 7,
    "mutationRoutesHidden": 5,
    "redactionDefault": "buyer-safe",
    "notes": [
      "Buyer Viewer mode hides mutation actions and sensitive payload surfaces by contract.",
      "Each route declares whether it binds through API or demo artifact adapters.",
      "Screens use empty/error/loading states that explain the next review action."
    ]
  }
} as const;

export const premiumCommandCenter = {
  "valuationPositioning": {
    "headline": "A policy-language control plane for governing autonomous agent behavior before it becomes enterprise infrastructure debt.",
    "referenceValue": "$1.2B strategic ceiling narrative",
    "valuationLogic": [
      "Own language layer: AIPL defines governance intent as code rather than dashboard-only policy notes.",
      "Runtime proof layer: decisions, MCP calls, blast-radius scenarios and ledger events converge into diligence-ready evidence.",
      "Buyer independence: persona-safe review surfaces make the asset explain itself without founder dependency.",
      "Category-shaping option value: the UI positions AIPC as a standard candidate, not a compliance sidebar."
    ]
  },
  "premiumMetrics": [
    {
      "label": "Governed surfaces",
      "value": "12",
      "detail": "Policy, graph, plan, blast radius, decisions, compliance, evidence, registry, tests, incidents, MCP, API contracts",
      "tone": "good"
    },
    {
      "label": "Buyer-safe routes",
      "value": "9",
      "detail": "Diligence mode hides mutation and raw payload surfaces while preserving product proof",
      "tone": "good"
    },
    {
      "label": "Mutation surfaces locked",
      "value": "3",
      "detail": "Apply, approve and runtime mutation controls remain guarded outside internal mode",
      "tone": "warning"
    },
    {
      "label": "Review posture",
      "value": "Self-explaining",
      "detail": "Every card declares what it proves, how to read it and which artifact comes next",
      "tone": "good"
    }
  ],
  "governanceLayers": [
    {
      "id": "aipl",
      "title": "AIPL Language",
      "description": "Policy intent becomes a compiled governance contract rather than a buried prompt convention.",
      "strength": 96
    },
    {
      "id": "compiler",
      "title": "Compiler & Diagnostics",
      "description": "Validation, semantic checks, target exports and regression traces before any runtime action.",
      "strength": 91
    },
    {
      "id": "runtime",
      "title": "Runtime Enforcement",
      "description": "PDP, MCP gateway and tool-call controls enforce decisions at execution boundaries.",
      "strength": 88
    },
    {
      "id": "evidence",
      "title": "Evidence Room",
      "description": "Buyer, CISO, legal and platform packets convert technical behavior into reviewable proof.",
      "strength": 94
    },
    {
      "id": "handoff",
      "title": "Zero-Founder Handoff",
      "description": "Onboarding, API catalog, route contracts, demo trilogy and limitations make the product transferable.",
      "strength": 92
    }
  ],
  "timeline": [
    {
      "title": "Declare",
      "detail": "AIPL policy captures allowed agents, tools, actions, approvals and evidence expectations."
    },
    {
      "title": "Compile",
      "detail": "Compiler surfaces diagnostics, semantic diffs, compliance mapping and target exports."
    },
    {
      "title": "Simulate",
      "detail": "Blast-radius and attack simulation explain failure paths before production exposure."
    },
    {
      "title": "Enforce",
      "detail": "Runtime and MCP governance evaluate decisions before sensitive tool execution."
    },
    {
      "title": "Prove",
      "detail": "Ledger, evidence packets and incident reconstruction preserve buyer-grade proof."
    }
  ],
  "riskNodes": [
    {
      "name": "External email send",
      "x": 18,
      "y": 28,
      "risk": "medium"
    },
    {
      "name": "Payroll mutation",
      "x": 72,
      "y": 34,
      "risk": "guarded"
    },
    {
      "name": "PII retrieval",
      "x": 49,
      "y": 64,
      "risk": "medium"
    },
    {
      "name": "MCP tool call",
      "x": 28,
      "y": 78,
      "risk": "safe"
    },
    {
      "name": "Approval bypass",
      "x": 83,
      "y": 72,
      "risk": "blocked"
    }
  ],
  "integrationTargets": [
    "OpenAPI",
    "MCP Gateway",
    "OPA/Rego",
    "Cedar",
    "SIEM",
    "Kubernetes Admission",
    "Runtime JS",
    "Runtime Python",
    "Evidence Room",
    "Buyer Room"
  ],
  "commandPalette": [
    "Generate buyer summary packet",
    "Run MCP tool-call simulation",
    "Open blast-radius proof path",
    "Export CISO evidence bundle",
    "Switch to legal redaction profile",
    "Inspect AIPL compiler diagnostics",
    "Open route contract catalog",
    "Replay incident reconstruction"
  ]
} as const;

export type CommandCenterModel = typeof commandCenterModel;
export type CommandCenterBundle = typeof commandCenterBundle;
export type CommandCenterScreen = typeof commandCenterModel.screens[number];
export type CommandCenterRoute = typeof commandCenterBundle.routes[number];
export type CommandCenterPersona = typeof commandCenterBundle.personaModes[number];
export type PremiumTone = 'neutral' | 'good' | 'warning' | 'danger';
