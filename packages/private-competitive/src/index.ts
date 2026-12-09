import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';

export type CompetitiveLayerId =
  | 'agent-identity'
  | 'runtime-enforcement'
  | 'mcp-gateway'
  | 'grc-ai-governance'
  | 'opa-rego-cedar'
  | 'policy-compiler-control-plane';

export type BuyerValueCaseId = 'microsoft' | 'kyndryl' | 'security-platform';

export interface CompetitiveLayer {
  id: CompetitiveLayerId;
  label: string;
  typicalStrength: string;
  typicalGap: string;
  aipcPosition: string;
  proofArtifacts: string[];
}

export interface Battlecard {
  id: string;
  title: string;
  confidentiality: 'private-data-room-only';
  acknowledgeStrengths: string[];
  aipcDifferentiation: string[];
  acquisitionLogic: string[];
  buyerProofPath: string[];
  doNotSayPublicly: string[];
  caveats: string[];
}

export interface BuyerSpecificValueCase {
  id: BuyerValueCaseId;
  title: string;
  confidentiality: 'private-data-room-only';
  strategicRationale: string[];
  integrationThesis: string[];
  valueDefense: string[];
  diligenceArtifacts: string[];
  carefulLanguage: string[];
}

export interface StandardOptionMemo {
  title: string;
  confidentiality: 'private-data-room-only';
  thesis: string;
  whyItMatters: string[];
  requiredProof: string[];
  nonClaims: string[];
}

export interface PrivateCompetitiveMatrix {
  schemaVersion: 'aipc.private-competitive-matrix.v1';
  generatedAt: string;
  policyName?: string;
  policyVersion?: string;
  confidentiality: 'private-data-room-only';
  handlingRules: string[];
  categoryMatrix: CompetitiveLayer[];
  battlecards: Battlecard[];
  buyerSpecificValueCases: BuyerSpecificValueCase[];
  standardOptionMemo: StandardOptionMemo;
  reviewChecklist: Array<{ id: string; status: 'pass' | 'manual-review'; item: string; evidence: string }>;
}

export function buildPrivateCompetitiveMatrix(input: { policyName?: string; policyVersion?: string; generatedAt?: string } = {}): PrivateCompetitiveMatrix {
  const categoryMatrix = buildCategoryMatrix();
  const battlecards = [
    buildRuntimeGovernanceBattlecard(),
    buildMcpGatewayBattlecard(),
    buildIdentityLayerBattlecard(),
    buildGrcBattlecard(),
    buildPolicyEngineBattlecard()
  ];
  const buyerSpecificValueCases = [buildMicrosoftValueCase(), buildKyndrylValueCase(), buildSecurityPlatformValueCase()];
  return {
    schemaVersion: 'aipc.private-competitive-matrix.v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    policyName: input.policyName,
    policyVersion: input.policyVersion,
    confidentiality: 'private-data-room-only',
    handlingRules: [
      'Private / data-room only. Do not publish as a public competitor attack page.',
      'Use architecture, workflow, tests, artifacts, and limitations as the basis for differentiation.',
      'Do not make factual claims about a named competitor unless independently verified immediately before use.',
      'Do not imply certification, official compatibility, legal advice, regulatory approval, or production penetration testing.',
      'Do not expose unrelated Cyravon materials, portfolio inventory, internal pricing sheets, or non-AIPC assets.'
    ],
    categoryMatrix,
    battlecards,
    buyerSpecificValueCases,
    standardOptionMemo: buildStandardOptionMemo(),
    reviewChecklist: [
      { id: 'CMP-FACT-001', status: 'manual-review', item: 'Named competitor facts require fresh factual review before buyer use.', evidence: 'docs/private-competitive/*' },
      { id: 'CMP-LEAK-001', status: 'pass', item: 'Documents are marked private/data-room-only and avoid public-attack framing.', evidence: 'docs/private-competitive/overview.md' },
      { id: 'CMP-CLAIM-001', status: 'pass', item: 'Official compatibility/certification claims are explicitly avoided.', evidence: 'docs/private-competitive/overview.md' },
      { id: 'CMP-VALUE-001', status: 'pass', item: 'AIPC value is defended through language, compiler, runtime surfaces, evidence, tests, UI, and transfer package.', evidence: 'release/demo-artifacts + release/test-results + docs/language' }
    ]
  };
}

export function renderPrivateCompetitiveOverviewMarkdown(matrix: PrivateCompetitiveMatrix): string {
  const layerRows = matrix.categoryMatrix.map((layer) => `| ${layer.label} | ${layer.typicalStrength} | ${layer.typicalGap} | ${layer.aipcPosition} |`).join('\n');
  const battlecardIndex = matrix.battlecards.map((card) => `- [${card.title}](./${card.id}.md)`).join('\n');
  const buyerIndex = matrix.buyerSpecificValueCases.map((item) => `- [${item.title}](./buyer-specific-${item.id}.md)`).join('\n');
  return `# AIPC Private Competitive Matrix\n\n**Classification:** private/data-room only  \n**Generated:** ${matrix.generatedAt}\n${matrix.policyName ? `**Policy:** ${matrix.policyName}${matrix.policyVersion ? `@${matrix.policyVersion}` : ''}\n` : ''}\n\n## Handling rules\n\n${matrix.handlingRules.map((item) => `- ${item}`).join('\n')}\n\n## Category matrix\n\n| Market layer | Competitor strength | Typical gap | AIPC position |\n|---|---|---|---|\n${layerRows}\n\n## Battlecards\n\n${battlecardIndex}\n\n## Buyer-specific value cases\n\n${buyerIndex}\n\n## Standard-option memo\n\n${matrix.standardOptionMemo.thesis}\n\n${matrix.standardOptionMemo.whyItMatters.map((item) => `- ${item}`).join('\n')}\n\n## Review checklist\n\n${matrix.reviewChecklist.map((item) => `- ${item.status.toUpperCase()} — ${item.item} (${item.evidence})`).join('\n')}\n`;
}

export function renderBattlecardMarkdown(card: Battlecard): string {
  return `# ${card.title}\n\n**Classification:** private/data-room only\n\n## Acknowledge strengths\n${card.acknowledgeStrengths.map((item) => `- ${item}`).join('\n')}\n\n## AIPC differentiation\n${card.aipcDifferentiation.map((item) => `- ${item}`).join('\n')}\n\n## Acquisition logic\n${card.acquisitionLogic.map((item) => `- ${item}`).join('\n')}\n\n## Buyer proof path\n${card.buyerProofPath.map((item) => `- ${item}`).join('\n')}\n\n## Do not say publicly\n${card.doNotSayPublicly.map((item) => `- ${item}`).join('\n')}\n\n## Caveats\n${card.caveats.map((item) => `- ${item}`).join('\n')}\n`;
}

export function renderBuyerSpecificValueCaseMarkdown(valueCase: BuyerSpecificValueCase): string {
  return `# ${valueCase.title}\n\n**Classification:** private/data-room only\n\n## Strategic rationale\n${valueCase.strategicRationale.map((item) => `- ${item}`).join('\n')}\n\n## Integration thesis\n${valueCase.integrationThesis.map((item) => `- ${item}`).join('\n')}\n\n## Value defense\n${valueCase.valueDefense.map((item) => `- ${item}`).join('\n')}\n\n## Diligence artifacts\n${valueCase.diligenceArtifacts.map((item) => `- ${item}`).join('\n')}\n\n## Careful language\n${valueCase.carefulLanguage.map((item) => `- ${item}`).join('\n')}\n`;
}

export function renderStandardOptionMemoMarkdown(memo: StandardOptionMemo): string {
  return `# ${memo.title}\n\n**Classification:** ${memo.confidentiality}\n\n## Thesis\n\n${memo.thesis}\n\n## Why it matters\n${memo.whyItMatters.map((item) => `- ${item}`).join('\n')}\n\n## Required proof\n${memo.requiredProof.map((item) => `- ${item}`).join('\n')}\n\n## Non-claims\n${memo.nonClaims.map((item) => `- ${item}`).join('\n')}\n`;
}

export function renderNoPublicLeakageReview(matrix: PrivateCompetitiveMatrix): string {
  const checks = [
    'Private/data-room classification present on overview, battlecards, buyer value cases, and standard-option memo.',
    'No public competitor attack language is required for the value thesis.',
    'Named buyer notes are strategic archetype notes and must not be described as buyer interest or buyer validation.',
    'No unrelated portfolio inventory is needed to defend AIPC.',
    'All official-compatibility claims remain caveated unless separately verified.'
  ];
  return `# AIPC No-Public-Leakage Review\n\nClassification: **${matrix.confidentiality}**\n\n${checks.map((item) => `- [x] ${item}`).join('\n')}\n`;
}

export function writePrivateCompetitiveArtifacts(matrix: PrivateCompetitiveMatrix, rootDir: string): string[] {
  const written: string[] = [];
  const write = (relativePath: string, body: string): void => {
    const path = join(rootDir, relativePath);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
    written.push(path);
  };
  write('docs/private-competitive/overview.md', renderPrivateCompetitiveOverviewMarkdown(matrix));
  for (const card of matrix.battlecards) {
    write(`docs/private-competitive/${card.id}.md`, renderBattlecardMarkdown(card));
  }
  for (const valueCase of matrix.buyerSpecificValueCases) {
    write(`docs/private-competitive/buyer-specific-${valueCase.id}.md`, renderBuyerSpecificValueCaseMarkdown(valueCase));
  }
  write('docs/private-competitive/standard-option-memo.md', renderStandardOptionMemoMarkdown(matrix.standardOptionMemo));
  write('docs/private-competitive/no-public-leakage-review.md', renderNoPublicLeakageReview(matrix));
  write('release/buyer-room/private-competitive-matrix.json', JSON.stringify(matrix, null, 2));
  write('release/buyer-room/private-competitive-overview.md', renderPrivateCompetitiveOverviewMarkdown(matrix));
  return written;
}

function buildCategoryMatrix(): CompetitiveLayer[] {
  return [
    {
      id: 'agent-identity',
      label: 'Agent identity / agent access',
      typicalStrength: 'Strong answer to who the agent is, which service or workload owns it, and how identity is issued.',
      typicalGap: 'Often stops before policy lifecycle, risk simulation, plan review, rollback, and proof-grade evidence.',
      aipcPosition: 'AIPC complements identity by defining what behavior is allowed, under which policy version, with which approvals and evidence.',
      proofArtifacts: ['docs/language/AIPL-SPEC-v1.0.md', 'openapi/aipc-control-plane-api.json', 'release/demo-artifacts/observability/trace-chain.json']
    },
    {
      id: 'runtime-enforcement',
      label: 'Runtime governance platforms',
      typicalStrength: 'Runtime allow/deny controls, logs, enforcement hooks, and operational visibility.',
      typicalGap: 'Can be runtime-bound and less strong as upstream source-of-truth, compiler, plan/apply lifecycle, and standard-candidate language.',
      aipcPosition: 'AIPC sits upstream as policy language, compiler, test lab, plan/apply/rollback, multi-target export, and evidence lifecycle.',
      proofArtifacts: ['release/demo-artifacts/runtime-e2e/runtime-e2e-report.md', 'release/exports/sample-targets/target-registry.json']
    },
    {
      id: 'mcp-gateway',
      label: 'MCP gateways',
      typicalStrength: 'Tool-call mediation, tool registry, server trust and schema-level gateway behavior.',
      typicalGap: 'May not own broader policy intent, change review, blast-radius simulation, evidence room, SIEM trace, or multi-runtime governance.',
      aipcPosition: 'AIPC treats MCP as one enforcement surface governed by a broader policy lifecycle and proof layer.',
      proofArtifacts: ['release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.md', 'docs/mcp-gateway-runtime.md']
    },
    {
      id: 'grc-ai-governance',
      label: 'GRC / AI governance dashboards',
      typicalStrength: 'Organizes obligations, inventories, assessments, workflows, and management visibility.',
      typicalGap: 'Often dashboard-first and not executable at runtime, not compiler-backed, and not source-map-linked to decisions.',
      aipcPosition: 'AIPC is executable governance-as-code with runtime decisions, ledger proof, evidence exports, tests, and artifacts.',
      proofArtifacts: ['docs/evidence-room.md', 'release/demo-artifacts/demo-trilogy/demo-trilogy.md', 'release/test-results/test-matrix.md']
    },
    {
      id: 'opa-rego-cedar',
      label: 'OPA/Rego/Cedar-only stacks',
      typicalStrength: 'Mature policy evaluation primitives and familiar enterprise authorization patterns.',
      typicalGap: 'Usually not agent-native language, buyer-readable policy lifecycle, MCP/K8s/runtime bundle, or evidence-room product.',
      aipcPosition: 'AIPC can emit into these substrates while preserving AIPL as the agent-native governance source language.',
      proofArtifacts: ['docs/interop/target-matrix.md', 'release/exports/sample-targets/']
    },
    {
      id: 'policy-compiler-control-plane',
      label: 'Policy compiler / control-plane layer',
      typicalStrength: 'Defines source-of-truth, validates changes, compiles outputs, simulates risk, applies safely, and proves decisions.',
      typicalGap: 'This is the category AIPC aims to own rather than a competitor category it merely reacts to.',
      aipcPosition: 'AIPC combines language, compiler, runtime surfaces, observability, evidence room, UI, demos, tests, and transfer package.',
      proofArtifacts: ['docs/language/AIPL-SPEC-v1.0.md', 'openapi/aipc-control-plane-api.json', 'release/final-verification-report.json']
    }
  ];
}

function buildRuntimeGovernanceBattlecard(): Battlecard {
  return {
    id: 'runtime-governance',
    title: 'Battlecard: runtime governance platforms',
    confidentiality: 'private-data-room-only',
    acknowledgeStrengths: [
      'Runtime governance vendors can sit close to agent execution and may already have operational hooks and logs.',
      'They can be natural homes for policy decision points and enterprise observability integrations.'
    ],
    aipcDifferentiation: [
      'AIPC is not only an allow/deny layer; it is policy lifecycle infrastructure: define, validate, test, simulate, plan, apply, drift-detect, roll back, enforce, and prove.',
      'AIPL creates a branded, agent-native source language instead of relying only on runtime configuration.',
      'Multi-target exports reduce lock-in and let AIPC become the upstream governance compiler even if enforcement is distributed.'
    ],
    acquisitionLogic: [
      'A runtime platform could acquire AIPC to add language, compiler, plan/apply, evidence room, and buyer-ready standard-option narrative faster than building internally.',
      'AIPC can become the lifecycle and proof layer above existing runtime controls.'
    ],
    buyerProofPath: ['docs/language/AIPL-SPEC-v1.0.md', 'release/demo-artifacts/runtime-e2e/runtime-e2e-report.md', 'release/test-results/test-summary.json'],
    doNotSayPublicly: ['Do not say runtime vendors are weak or incomplete.', 'Do not claim AIPC is already a market standard.', 'Do not claim buyer integrations are production-certified.'],
    caveats: ['Named competitor facts require fresh review before use.', 'This is acquisition positioning, not legal or financial advice.']
  };
}

function buildMcpGatewayBattlecard(): Battlecard {
  return {
    id: 'mcp-gateways',
    title: 'Battlecard: MCP gateways',
    confidentiality: 'private-data-room-only',
    acknowledgeStrengths: [
      'MCP gateways address a hot surface: tool-call mediation, server trust, schema handling, and agent-to-tool traffic.',
      'Gateway products can become operationally sticky because they sit directly in the call path.'
    ],
    aipcDifferentiation: [
      'AIPC includes an executable MCP gateway but frames it as one surface in a larger governance lifecycle.',
      'The policy source, risk simulation, approval logic, ledger events, SIEM traces, and evidence exports live above the gateway.',
      'AIPC can emit MCP policy artifacts while also emitting OPA/Rego, Cedar, K8s admission, and runtime JSON outputs.'
    ],
    acquisitionLogic: [
      'An MCP gateway company could acquire AIPC to move from mediation to policy lifecycle ownership.',
      'A broader platform buyer could use AIPC to prevent MCP governance from becoming isolated tool plumbing.'
    ],
    buyerProofPath: ['release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.json', 'docs/mcp-gateway-runtime.md', 'docs/interop/target-matrix.md'],
    doNotSayPublicly: ['Do not frame MCP gateways as trivial.', 'Do not imply AIPC replaces every gateway feature.', 'Do not expose internal gateway scenario details before controlled buyer review.'],
    caveats: ['MCP ecosystem behavior may change quickly; refresh technical comparisons before external use.']
  };
}

function buildIdentityLayerBattlecard(): Battlecard {
  return {
    id: 'identity-layers',
    title: 'Battlecard: agent identity layers',
    confidentiality: 'private-data-room-only',
    acknowledgeStrengths: [
      'Identity layers solve a foundational enterprise question: who or what is the agent?',
      'They can integrate naturally with access management, audit, workload identity, and enterprise security operations.'
    ],
    aipcDifferentiation: [
      'AIPC starts after identity: what may this agent do, under what policy version, after which approvals, with which evidence, and with what rollback path?',
      'AIPL can reference identity context without becoming only an identity product.',
      'Decision traces and evidence packets preserve policy hashes and actor context for buyer review.'
    ],
    acquisitionLogic: [
      'An identity/security buyer could acquire AIPC to add behavior-governance and evidence lifecycle on top of agent identity.',
      'This can convert identity into governed action, not only authenticated presence.'
    ],
    buyerProofPath: ['openapi/aipc-control-plane-api.json', 'release/demo-artifacts/observability/trace-chain.md', 'docs/security/security-hardening-report-v2.json'],
    doNotSayPublicly: ['Do not claim identity is unnecessary.', 'Do not claim AIPC has full buyer identity-provider certification.', 'Do not blur identity integration stubs with completed production integrations.'],
    caveats: ['External identity binding remains buyer-environment integration unless separately completed.']
  };
}

function buildGrcBattlecard(): Battlecard {
  return {
    id: 'grc-ai-governance',
    title: 'Battlecard: GRC and AI governance dashboards',
    confidentiality: 'private-data-room-only',
    acknowledgeStrengths: [
      'GRC platforms are useful for inventory, mapping controls, workflows, responsibility tracking, and reporting.',
      'They often have executive-friendly language and procurement familiarity.'
    ],
    aipcDifferentiation: [
      'AIPC turns governance into executable artifacts, not only records of governance intent.',
      'Policy tests, attack simulation, runtime decisions, ledger proof, and evidence bundles make the system reviewable by technical and non-technical buyers.',
      'The Command Center and demo trilogy convert deep technical controls into understandable buyer proof.'
    ],
    acquisitionLogic: [
      'A GRC buyer could acquire AIPC to become executable in agentic AI governance rather than only dashboarding AI risk.',
      'AIPC can provide the proof spine behind AI governance workflows.'
    ],
    buyerProofPath: ['docs/evidence-room.md', 'release/demo-artifacts/demo-trilogy/demo-trilogy.md', 'release/test-results/test-matrix.md'],
    doNotSayPublicly: ['Do not call dashboard vendors fake governance.', 'Do not imply legal compliance is automatically achieved.', 'Do not publish private category framing as a public attack page.'],
    caveats: ['Compliance mappings are technical evidence, not legal conclusions.']
  };
}

function buildPolicyEngineBattlecard(): Battlecard {
  return {
    id: 'opa-rego-cedar',
    title: 'Battlecard: OPA/Rego/Cedar-only policy stacks',
    confidentiality: 'private-data-room-only',
    acknowledgeStrengths: [
      'General policy engines and authorization languages are mature, respected, and can be deeply embedded.',
      'Buyers may already have internal teams familiar with Rego, Cedar-style authorization, or policy-as-code patterns.'
    ],
    aipcDifferentiation: [
      'AIPC does not need to fight policy engines head-on; it can compile into them while owning agent-native governance intent.',
      'AIPL includes agent, tool, data source, approval, evidence, memory, deployment, regulatory profile, and rule primitives.',
      'Source maps connect emitted target rules back to buyer-readable AIPL intent.'
    ],
    acquisitionLogic: [
      'A policy-engine buyer could use AIPC to enter the agent-governance category with a language and review room already packaged.',
      'A security/runtime buyer could use AIPC as the agent-native layer above existing authorization engines.'
    ],
    buyerProofPath: ['docs/language/grammar.ebnf', 'docs/interop/target-matrix.md', 'release/exports/sample-targets/target-registry.json'],
    doNotSayPublicly: ['Do not say AIPC replaces all policy engines.', 'Do not overclaim official compatibility with named ecosystems.', 'Do not treat export adapters as certified integrations.'],
    caveats: ['Target semantics must be reviewed when binding to a specific buyer runtime.']
  };
}

function buildMicrosoftValueCase(): BuyerSpecificValueCase {
  return {
    id: 'microsoft',
    title: 'Buyer-specific value case: Microsoft archetype',
    confidentiality: 'private-data-room-only',
    strategicRationale: [
      'AIPC could strengthen an agent platform/security portfolio by adding a declarative policy lifecycle and evidence layer above agent runtimes and enterprise identity.',
      'The language/compiler posture makes AIPC a category-acceleration asset, not only a feature module.'
    ],
    integrationThesis: [
      'Position AIPC as a neutral upstream policy lifecycle layer that can export into buyer-specific controls.',
      'Use Microsoft-style export language only as a neutral adapter pattern unless official compatibility is independently verified.'
    ],
    valueDefense: ['AIPL moat', 'Multi-target compiler', 'Runtime/MCP/K8s surfaces', 'Evidence/SIEM/forensic trace', 'Buyer-friendly Command Center and demo trilogy'],
    diligenceArtifacts: ['docs/valuation/standard-option-thesis.md', 'docs/interop/target-matrix.md', 'release/demo-artifacts/runtime-e2e/runtime-e2e-report.md'],
    carefulLanguage: ['Do not claim Microsoft validation or partnership.', 'Do not claim official compatibility unless formal review exists.', 'Frame as strategic fit / acquisition logic, not buyer interest.']
  };
}

function buildKyndrylValueCase(): BuyerSpecificValueCase {
  return {
    id: 'kyndryl',
    title: 'Buyer-specific value case: Kyndryl / managed enterprise services archetype',
    confidentiality: 'private-data-room-only',
    strategicRationale: [
      'AIPC can package agent governance into deployable evidence, runbooks, demos, and buyer review flows that enterprise service organizations can operationalize.',
      'The value is not only runtime control; it is repeatable governance transfer across complex customer environments.'
    ],
    integrationThesis: [
      'Use AIPC as a control-plane module that can sit over customer-specific runtimes, identity providers, SIEMs, and evidence workflows.',
      'The demo trilogy and release package reduce the services burden during presales and implementation.'
    ],
    valueDefense: ['Zero-founder-dependency package', 'Diligence-ready deployment profiles', 'Evidence room and transfer checklist', 'SIEM/export adapters', 'Manuals and onboarding in upcoming packs'],
    diligenceArtifacts: ['docs/deployment-v2.md', 'release/docker-smoke-report.json', 'release/transfer-checklist.md'],
    carefulLanguage: ['Do not claim customer deployment without a buyer pilot.', 'Do not claim managed-service certification.', 'Keep the value case focused on repeatable enterprise governance packaging.']
  };
}

function buildSecurityPlatformValueCase(): BuyerSpecificValueCase {
  return {
    id: 'security-platform',
    title: 'Buyer-specific value case: Palo Alto / IBM / security platform archetype',
    confidentiality: 'private-data-room-only',
    strategicRationale: [
      'AIPC could help a security platform control the agent action boundary: tool calls, runtime decisions, policy testing, incident reconstruction, and proof artifacts.',
      'It gives a security buyer a way to speak to CISO, platform engineering, and legal/compliance personas with one asset.'
    ],
    integrationThesis: [
      'Bind AIPC decision and trace outputs into existing security telemetry, case management, and runtime enforcement surfaces.',
      'Keep AIPC as the policy lifecycle and proof layer rather than forcing it to replace incumbent SIEM/SOAR tooling.'
    ],
    valueDefense: ['Fail-closed defaults', 'MCP adversarial tests', 'Ledger tamper tests', 'SIEM-ready exports', 'Incident reconstruction and redaction'],
    diligenceArtifacts: ['release/security/security-posture-summary.md', 'release/demo-artifacts/observability/siem-export-summary.md', 'release/demo-artifacts/mcp-gateway/mcp-gateway-demo-report.md'],
    carefulLanguage: ['Do not claim SOC production deployment.', 'Do not claim penetration-test completion.', 'Do not present forensic evidence as legal conclusion.']
  };
}

function buildStandardOptionMemo(): StandardOptionMemo {
  return {
    title: 'AIPC Standard-Option Memo',
    confidentiality: 'private-data-room-only',
    thesis: 'AIPC is valuable as software, but its higher strategic optionality comes from becoming a standard-shaping policy lifecycle layer for governed AI agents: language, compiler, runtime surfaces, proof, tests, UI, and buyer-room transfer package moving together.',
    whyItMatters: [
      'A buyer could absorb AIPC not only to add features, but to influence how agent governance is described, implemented, reviewed, and evidenced.',
      'The language/compiler layer makes AIPC harder to commoditize than a dashboard or single-runtime hook.',
      'Interoperability exports preserve value even if enforcement substrates fragment across runtimes, identity stacks, and gateway products.',
      'Evidence and demo packaging make the category understandable to CISO, platform engineering, legal/compliance, and M&A reviewers.'
    ],
    requiredProof: [
      'AIPL v1.0 spec and grammar',
      'Compiler target registry and sample exports',
      'Executable MCP gateway and runtime E2E artifacts',
      'Security/test reports',
      'Command Center and demo trilogy',
      'Release package, source hygiene, transfer checklist, and limitations'
    ],
    nonClaims: [
      'Not an audited fairness opinion.',
      'Not a claim of market standard adoption.',
      'Not a claim of official Microsoft/AgentID/MCP/Kubernetes certification.',
      'Not legal or regulatory advice.'
    ]
  };
}
