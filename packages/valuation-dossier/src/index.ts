import { existsSync, mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';

export type DossierConfidentiality = 'private-data-room-only';

export interface MoneyRange {
  currency: 'USD';
  low: number;
  high: number;
  label: string;
  useCase: string;
}

export interface ValueDefenseItem {
  id: string;
  title: string;
  evidence: string[];
  valuationEffect: 'floor-support' | 'range-expansion' | 'strategic-premium' | 'haircut-reduction';
  buyerQuestionAnswered: string;
}

export interface BuyerSpecificValueCase {
  id: string;
  buyerArchetype: string;
  likelyRationale: string[];
  integrationPath: string[];
  premiumJustification: string[];
  caveats: string[];
}

export interface StrategicDiscountPolicy {
  headline: string;
  acceptableDiscountCases: string[];
  premiumBuyerCases: string[];
  unacceptableFraming: string[];
  negotiationNotes: string[];
}

export interface RiskHaircutItem {
  id: string;
  risk: string;
  haircutPressure: 'low' | 'medium' | 'high';
  mitigation: string;
  evidencePath: string;
}

export interface AipcValuationDossier {
  schemaVersion: 'aipc.valuation-dossier.v1';
  generatedAt: string;
  confidentiality: DossierConfidentiality;
  asset: 'AIPC';
  positioningSentence: string;
  valuationIsNot: string[];
  ranges: {
    versionNewDefensible: MoneyRange;
    standardOptionDiscussion: MoneyRange;
    liquidationNegotiation: MoneyRange;
  };
  thesisLayers: string[];
  whyHashicorpIsMetaphorNotAnchor: string[];
  valueDefenseMap: ValueDefenseItem[];
  buyerSpecificValueCases: BuyerSpecificValueCase[];
  strategicDiscountPolicy: StrategicDiscountPolicy;
  riskAndHaircutMap: RiskHaircutItem[];
  requiredEvidenceBeforeExternalUse: string[];
  caveats: string[];
}

export function buildAipcValuationDossier(generatedAt = new Date().toISOString()): AipcValuationDossier {
  return {
    schemaVersion: 'aipc.valuation-dossier.v1',
    generatedAt,
    confidentiality: 'private-data-room-only',
    asset: 'AIPC',
    positioningSentence: 'AIPC is the declarative policy lifecycle layer for governed AI agents: define intent, plan changes, test policies, simulate blast radius, apply safely, enforce across runtimes, detect drift, roll back and produce proof-grade evidence.',
    valuationIsNot: [
      'This is not an audited fairness opinion.',
      'This is not a guarantee of sale price, buyer interest, regulatory approval, or legal outcome.',
      'This is not ARR-based SaaS valuation guidance; AIPC is positioned as strategic IP/control-plane infrastructure.',
      'This dossier is a controlled negotiation artifact intended for data-room use with counsel/advisor review before external reliance.'
    ],
    ranges: {
      versionNewDefensible: {
        currency: 'USD',
        low: 855_000_000,
        high: 1_070_000_000,
        label: 'Version-new defensible strategic/IP range',
        useCase: 'Internal and private buyer-room framing after PACK-20 through PACK-37 hardening, before public standard traction is proven.'
      },
      standardOptionDiscussion: {
        currency: 'USD',
        low: 1_050_000_000,
        high: 1_400_000_000,
        label: 'Standard-option discussion range',
        useCase: 'Used only when the buyer can credibly extract category-control, standardization, platform lock-in, or defensive acquisition value.'
      },
      liquidationNegotiation: {
        currency: 'USD',
        low: 400_000_000,
        high: 550_000_000,
        label: 'Strategic discount / liquidity negotiation band',
        useCase: 'Potential clean-upfront path for a buyer that believes in the category thesis but cannot price the full standard-option upside.'
      }
    },
    thesisLayers: [
      'Agentic AI governance is becoming a lifecycle problem, not merely a runtime allow/block problem.',
      'AIPL makes governance intent reviewable, testable and portable before runtime enforcement.',
      'Compiler targets keep AIPC valuable even if the enterprise standardizes on multiple runtimes or policy engines.',
      'Evidence bundles, trace IDs, ledgers and incident reconstruction convert governance into defensible proof artifacts.',
      'Command Center, onboarding and manuals reduce founder dependency and turn the thesis into inspectable product behavior.'
    ],
    whyHashicorpIsMetaphorNotAnchor: [
      'Terraform is useful as a category metaphor because it made infrastructure intent declarative and operationally reviewable.',
      'HashiCorp should not be used as a simple numeric compression anchor because AIPC is not selling an infrastructure automation company with the same ARR profile, buyer universe, or lifecycle maturity.',
      'The more relevant valuation lens is strategic absorption of agent governance language, compiler, interop, evidence and runtime-control surfaces.',
      'Using Terraform only as metaphor prevents a false haircut while still explaining the category-control logic in familiar enterprise language.'
    ],
    valueDefenseMap: [
      {
        id: 'language-moat',
        title: 'AIPL language moat',
        evidence: ['docs/language/AIPL-SPEC-v1.0.md', 'docs/language/grammar.ebnf', 'tools/aipl-linter', 'tools/aipl-formatter', 'tools/vscode-aipl-syntax'],
        valuationEffect: 'strategic-premium',
        buyerQuestionAnswered: 'Is this only a dashboard, or can it become a policy language/control-plane standard?'
      },
      {
        id: 'compiler-interop',
        title: 'Multi-target compiler and interop exports',
        evidence: ['docs/interop/target-matrix.md', 'release/exports/sample-targets', 'packages/compiler-targets/src/index.ts'],
        valuationEffect: 'range-expansion',
        buyerQuestionAnswered: 'Will this remain valuable if the buyer already has OPA/Rego, Cedar, MCP gateways, Kubernetes or internal policy engines?'
      },
      {
        id: 'runtime-surfaces',
        title: 'Executable MCP, PDP, webhook and K8s runtime surfaces',
        evidence: ['apps/mcp-gateway', 'apps/runtime-demo', 'docs/runtime-e2e.md', 'release/demo-artifacts/runtime-e2e'],
        valuationEffect: 'haircut-reduction',
        buyerQuestionAnswered: 'Is AIPC demonstrably connected to enforcement, or only a design artifact?'
      },
      {
        id: 'proof-evidence',
        title: 'Proof-grade evidence, observability and forensic trace layer',
        evidence: ['docs/observability.md', 'docs/incident-reconstruction.md', 'release/demo-artifacts/observability', 'packages/incident-reconstruction/src/index.ts'],
        valuationEffect: 'floor-support',
        buyerQuestionAnswered: 'Can the buyer prove what happened before, during and after an agent action?'
      },
      {
        id: 'buyer-transferability',
        title: 'Zero-founder-dependency transfer package',
        evidence: ['docs/manuals', 'docs/onboarding-product-guide.md', 'release/buyer-room/manual-suite-index.md', 'release/demo-artifacts/demo-trilogy'],
        valuationEffect: 'haircut-reduction',
        buyerQuestionAnswered: 'Can a buyer understand, run and diligence the asset without relying on the founder to narrate every layer?'
      },
      {
        id: 'security-tests-release',
        title: 'Security posture, test corpus and release hygiene',
        evidence: ['release/security/security-posture-summary.md', 'release/test-results/test-summary.json', 'release/final-verification-report.json', 'release/hygiene-report.md'],
        valuationEffect: 'floor-support',
        buyerQuestionAnswered: 'Is this diligence-clean enough to avoid prototype discounting?'
      }
    ],
    buyerSpecificValueCases: [
      {
        id: 'microsoft',
        buyerArchetype: 'Microsoft / hyperscale AI platform archetype',
        likelyRationale: [
          'Absorb an agent governance language/control-plane layer before the market standardizes elsewhere.',
          'Integrate policy lifecycle, developer tooling, runtime exports and proof artifacts around existing AI/security/cloud surfaces.',
          'Use AIPC defensively so another platform cannot own the upstream governance grammar.'
        ],
        integrationPath: ['AIPL language/tooling', 'compiler targets', 'Entra/OIDC adapter contract', 'Sentinel-style SIEM export', 'developer and governance workflows'],
        premiumJustification: ['category-control value', 'defensive acquisition value', 'platform lock-in expansion', 'evidence moat'],
        caveats: ['No official Microsoft compatibility claim is made in this dossier.', 'Buyer-specific integration would require technical validation and counsel review.']
      },
      {
        id: 'kyndryl',
        buyerArchetype: 'Kyndryl / enterprise managed services archetype',
        likelyRationale: [
          'Package AIPC into advisory, implementation and managed-control-plane offerings for enterprise AI agent governance.',
          'Use evidence bundles and demo trilogy to sell governance maturity programs without inventing a language from scratch.',
          'Turn agent governance into repeatable delivery IP across regulated clients.'
        ],
        integrationPath: ['manual suite', 'operator quickstart', 'deployment guides', 'buyer-room demos', 'SIEM/export adapters'],
        premiumJustification: ['service attach revenue potential', 'repeatable enterprise governance methodology', 'accelerated market narrative'],
        caveats: ['Services buyer value depends on distribution and execution capacity.', 'AIPC should be framed as strategic IP, not a fully hosted services platform.']
      },
      {
        id: 'security-platform',
        buyerArchetype: 'Palo Alto / IBM / enterprise security platform archetype',
        likelyRationale: [
          'Add agent-native governance lifecycle and proof artifacts to existing security control planes.',
          'Differentiate from runtime-only controls by owning policy intent, plan/apply, drift, rollback and evidence lineage.',
          'Use MCP gateway and incident reconstruction surfaces as hot-market demos for agentic security.'
        ],
        integrationPath: ['MCP gateway', 'PDP runtime', 'SIEM exports', 'security posture reports', 'evidence room'],
        premiumJustification: ['security category expansion', 'CISO buyer relevance', 'runtime plus proof-layer differentiation'],
        caveats: ['No independent penetration test or certification is claimed.', 'Production binding to SOC/SIEM/WORM/KMS remains buyer-environment work.']
      },
      {
        id: 'runtime-governance-buyer',
        buyerArchetype: 'Runtime governance / agent identity / MCP gateway company archetype',
        likelyRationale: [
          'Move upstream from allow/block and identity into lifecycle, compiler and evidence-as-code territory.',
          'Avoid building a full policy language and buyer-room package internally under market time pressure.',
          'Acquire interoperability and standard-option narrative before larger platforms compress the category.'
        ],
        integrationPath: ['AIPL spec', 'compiler targets', 'MCP policy export', 'runtime JSON export', 'battlecards'],
        premiumJustification: ['time-to-category acceleration', 'language moat acquisition', 'competitive repositioning'],
        caveats: ['Buyer capability and previous acquisition behavior should be validated before serious outreach.', 'AIPC should not be pitched as replacing every runtime control surface.']
      }
    ],
    strategicDiscountPolicy: {
      headline: 'Strategic discount can be rational when it buys clean upfront liquidity, reference credibility and fast category placement; it should not be framed as desperation.',
      acceptableDiscountCases: [
        'Buyer can close cleanly with overwhelmingly upfront consideration and limited founder dependency.',
        'Buyer genuinely believes in the category thesis but cannot justify full standard-option pricing yet.',
        'Deal creates strategic credibility that improves pricing power for later Cyravon assets without exposing unrelated portfolio material.',
        'Process is faster, cleaner and lower-risk than holding for theoretical top-tier platform premium.'
      ],
      premiumBuyerCases: [
        'Top platform/security buyer can plausibly use AIPC for category-control, defensive acquisition or ecosystem standardization.',
        'Buyer has distribution that could turn AIPL/control-plane logic into de facto market infrastructure.',
        'Buyer can integrate AIPC across existing cloud, security, AI, identity, developer and compliance surfaces.',
        'Buyer wants exclusivity that removes the standard-option upside from the market.'
      ],
      unacceptableFraming: [
        'Do not frame discount as lack of confidence in the asset.',
        'Do not accept founder-dependent services obligations to justify a lower price.',
        'Do not imply certified production readiness or official third-party compatibility to defend price.',
        'Do not reveal broader Cyravon portfolio strategy as part of AIPC pricing.'
      ],
      negotiationNotes: [
        'Keep headline valuation, liquidation price and standard-option price separate.',
        'Use product evidence first, valuation narrative second, and buyer-specific strategic upside third.',
        'Counsel/M&A advisor review is recommended before external use of any valuation number.',
        'Top-tier buyer pricing should account for what they prevent competitors from owning, not only what they integrate on day one.'
      ]
    },
    riskAndHaircutMap: [
      {
        id: 'no-arr',
        risk: 'Limited/no ARR means traditional SaaS revenue multiples are not the right proof mechanism.',
        haircutPressure: 'medium',
        mitigation: 'Frame as strategic IP/control-plane asset with transferable product evidence, not ARR business sale.',
        evidencePath: 'docs/valuation/AIPC-Valuation-Dossier.md'
      },
      {
        id: 'third-party-compatibility',
        risk: 'Interop adapters can be mistaken for official vendor compatibility.',
        haircutPressure: 'low',
        mitigation: 'Explicitly label outputs as export adapters/integration-ready formats unless formal validation exists.',
        evidencePath: 'docs/interop/target-matrix.md'
      },
      {
        id: 'production-integration',
        risk: 'Buyer may expect fully bound identity/KMS/SIEM/WORM integrations.',
        haircutPressure: 'medium',
        mitigation: 'Ship adapter contracts, deployment profiles, limitations docs and security posture summary with honest buyer-integration boundaries.',
        evidencePath: 'docs/manuals/AIPC-Limitations-and-Responsibilities.md'
      },
      {
        id: 'standard-option-unproven',
        risk: 'Standard-option value is strategic and not externally proven through market adoption yet.',
        haircutPressure: 'high',
        mitigation: 'Separate version-new defensible range from standard-option discussion and use the latter only with buyers that can extract category-control value.',
        evidencePath: 'docs/valuation/standard-option-thesis.md'
      },
      {
        id: 'security-certification',
        risk: 'Security score can be overread as penetration test or certification.',
        haircutPressure: 'low',
        mitigation: 'Use enterprise-demo-ready language and keep non-certification caveats visible.',
        evidencePath: 'release/security/security-posture-summary.md'
      }
    ],
    requiredEvidenceBeforeExternalUse: [
      'Run npm test and attach release/test-results/test-summary.json.',
      'Run npm run release:verify and attach release/final-verification-report.json.',
      'Run npm run final:hard-polish and attach release/final-gate-v2-report.json.',
      'Review buyer-specific claims with counsel/advisor before sending to external parties.',
      'Keep this dossier inside controlled data room or tightly scoped private buyer communications.'
    ],
    caveats: [
      'All valuation numbers are strategic negotiation ranges, not financial, legal, tax or M&A advice.',
      'No buyer interest, certification, production penetration test, regulatory approval or official third-party compatibility is implied.',
      'AIPC should be presented as standard-capable and category-ready, not as already market-standardized.',
      'External publication of this dossier is not recommended because it exposes negotiation logic and category strategy.'
    ]
  };
}

export function renderValuationDossierMarkdown(dossier: AipcValuationDossier): string {
  return `# AIPC Valuation Dossier

**Confidentiality:** ${dossier.confidentiality}
**Generated:** ${dossier.generatedAt}

## Positioning

${dossier.positioningSentence}

## Valuation ranges

| Range | Low | High | Use case |
|---|---:|---:|---|
| ${dossier.ranges.versionNewDefensible.label} | ${formatUsd(dossier.ranges.versionNewDefensible.low)} | ${formatUsd(dossier.ranges.versionNewDefensible.high)} | ${dossier.ranges.versionNewDefensible.useCase} |
| ${dossier.ranges.standardOptionDiscussion.label} | ${formatUsd(dossier.ranges.standardOptionDiscussion.low)} | ${formatUsd(dossier.ranges.standardOptionDiscussion.high)} | ${dossier.ranges.standardOptionDiscussion.useCase} |
| ${dossier.ranges.liquidationNegotiation.label} | ${formatUsd(dossier.ranges.liquidationNegotiation.low)} | ${formatUsd(dossier.ranges.liquidationNegotiation.high)} | ${dossier.ranges.liquidationNegotiation.useCase} |

## What this valuation is not

${dossier.valuationIsNot.map((item) => `- ${item}`).join('\n')}

## Strategic thesis layers

${dossier.thesisLayers.map((item) => `- ${item}`).join('\n')}

## Why HashiCorp/Terraform is a metaphor, not a numeric anchor

${dossier.whyHashicorpIsMetaphorNotAnchor.map((item) => `- ${item}`).join('\n')}

## Value-defense map

| Layer | Effect | Buyer question answered | Evidence |
|---|---|---|---|
${dossier.valueDefenseMap.map((item) => `| ${item.title} | ${item.valuationEffect} | ${item.buyerQuestionAnswered} | ${item.evidence.join('<br>')} |`).join('\n')}

## Caveats

${dossier.caveats.map((item) => `- ${item}`).join('\n')}
`;
}

export function renderStandardOptionThesisMarkdown(dossier: AipcValuationDossier): string {
  return `# AIPC Standard-Option Thesis

**Confidentiality:** ${dossier.confidentiality}

## Core distinction

AIPC can be sold as a strong standalone control-plane asset. The standard-option premium applies only when a buyer can credibly turn AIPL, compiler targets, proof artifacts and runtime governance into category infrastructure.

## Standard-option discussion range

- Low: ${formatUsd(dossier.ranges.standardOptionDiscussion.low)}
- High: ${formatUsd(dossier.ranges.standardOptionDiscussion.high)}
- Use case: ${dossier.ranges.standardOptionDiscussion.useCase}

## Why this is different from ordinary feature acquisition

${dossier.thesisLayers.map((item) => `- ${item}`).join('\n')}

## Non-claims

${dossier.caveats.map((item) => `- ${item}`).join('\n')}
`;
}

export function renderBuyerSpecificValueCasesMarkdown(dossier: AipcValuationDossier): string {
  return `# AIPC Buyer-Specific Value Cases

**Confidentiality:** ${dossier.confidentiality}

${dossier.buyerSpecificValueCases.map((valueCase) => `## ${valueCase.buyerArchetype}

### Likely rationale
${valueCase.likelyRationale.map((item) => `- ${item}`).join('\n')}

### Integration path
${valueCase.integrationPath.map((item) => `- ${item}`).join('\n')}

### Premium justification
${valueCase.premiumJustification.map((item) => `- ${item}`).join('\n')}

### Caveats
${valueCase.caveats.map((item) => `- ${item}`).join('\n')}`).join('\n\n')}
`;
}

export function renderStrategicDiscountPolicyMarkdown(dossier: AipcValuationDossier): string {
  const policy = dossier.strategicDiscountPolicy;
  return `# AIPC Strategic Discount Policy

**Confidentiality:** ${dossier.confidentiality}

${policy.headline}

## Acceptable discount cases

${policy.acceptableDiscountCases.map((item) => `- ${item}`).join('\n')}

## Premium buyer cases

${policy.premiumBuyerCases.map((item) => `- ${item}`).join('\n')}

## Unacceptable framing

${policy.unacceptableFraming.map((item) => `- ${item}`).join('\n')}

## Negotiation notes

${policy.negotiationNotes.map((item) => `- ${item}`).join('\n')}
`;
}

export function renderRiskHaircutMapMarkdown(dossier: AipcValuationDossier): string {
  return `# AIPC Risk and Haircut Map

**Confidentiality:** ${dossier.confidentiality}

| Risk | Haircut pressure | Mitigation | Evidence |
|---|---|---|---|
${dossier.riskAndHaircutMap.map((item) => `| ${item.risk} | ${item.haircutPressure} | ${item.mitigation} | ${item.evidencePath} |`).join('\n')}

## Required evidence before external use

${dossier.requiredEvidenceBeforeExternalUse.map((item) => `- ${item}`).join('\n')}
`;
}

export function writeValuationDossierArtifacts(rootDir: string, dossier = buildAipcValuationDossier()): string[] {
  const files: Array<[string, string]> = [
    ['docs/valuation/AIPC-Valuation-Dossier.md', renderValuationDossierMarkdown(dossier)],
    ['docs/valuation/standard-option-thesis.md', renderStandardOptionThesisMarkdown(dossier)],
    ['docs/valuation/buyer-specific-value-cases.md', renderBuyerSpecificValueCasesMarkdown(dossier)],
    ['docs/valuation/strategic-discount-policy.md', renderStrategicDiscountPolicyMarkdown(dossier)],
    ['docs/valuation/risk-and-haircut-map.md', renderRiskHaircutMapMarkdown(dossier)],
    ['docs/valuation/AIPC-Valuation-Dossier.json', JSON.stringify(dossier, null, 2)],
    ['release/buyer-room/valuation-dossier-index.md', renderBuyerRoomValuationIndex(dossier)],
    ['release/buyer-room/valuation-dossier.json', JSON.stringify({ schemaVersion: dossier.schemaVersion, ranges: dossier.ranges, caveats: dossier.caveats, confidentiality: dossier.confidentiality }, null, 2)]
  ];
  const written: string[] = [];
  for (const [path, body] of files) {
    writeFile(join(rootDir, path), body);
    written.push(path);
  }
  return written;
}

export function renderBuyerRoomValuationIndex(dossier: AipcValuationDossier): string {
  return `# Buyer-Room Valuation Dossier Index

**Confidentiality:** ${dossier.confidentiality}

## Included documents

- docs/valuation/AIPC-Valuation-Dossier.md
- docs/valuation/standard-option-thesis.md
- docs/valuation/buyer-specific-value-cases.md
- docs/valuation/strategic-discount-policy.md
- docs/valuation/risk-and-haircut-map.md

## Approved range language

- Version-new defensible strategic/IP range: ${formatUsd(dossier.ranges.versionNewDefensible.low)} to ${formatUsd(dossier.ranges.versionNewDefensible.high)}.
- Standard-option discussion range: ${formatUsd(dossier.ranges.standardOptionDiscussion.low)} to ${formatUsd(dossier.ranges.standardOptionDiscussion.high)}.
- Strategic discount / liquidity negotiation band: ${formatUsd(dossier.ranges.liquidationNegotiation.low)} to ${formatUsd(dossier.ranges.liquidationNegotiation.high)}.

## Handling rules

${dossier.requiredEvidenceBeforeExternalUse.map((item) => `- ${item}`).join('\n')}
`;
}

export function validateValuationDossierArtifacts(rootDir: string): Array<{ path: string; status: 'present' | 'missing' }> {
  return [
    'docs/valuation/AIPC-Valuation-Dossier.md',
    'docs/valuation/standard-option-thesis.md',
    'docs/valuation/buyer-specific-value-cases.md',
    'docs/valuation/strategic-discount-policy.md',
    'docs/valuation/risk-and-haircut-map.md',
    'release/buyer-room/valuation-dossier-index.md'
  ].map((path) => ({ path, status: existsSync(join(rootDir, path)) ? 'present' : 'missing' }));
}

function formatUsd(value: number): string {
  if (value >= 1_000_000_000) return `US$${(value / 1_000_000_000).toFixed(2)}B`;
  return `US$${Math.round(value / 1_000_000)}M`;
}

function writeFile(path: string, body: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
}
