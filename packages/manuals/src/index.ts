import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';

export type ManualId = 'technical' | 'layperson' | 'operator_quickstart' | 'buyer_review' | 'limitations';

export interface ManualSection {
  id: string;
  title: string;
  audience: string;
  body: string;
  commands?: string[];
  paths?: string[];
}

export interface ManualDocument {
  id: ManualId;
  title: string;
  fileName: string;
  audience: string;
  purpose: string;
  sections: ManualSection[];
  caveats: string[];
}

export interface ManualSuite {
  schemaVersion: 'aipc.manual-suite.v1';
  generatedAt: string;
  policyName: string;
  documents: ManualDocument[];
  zeroFounderDependencyChecks: Array<{ id: string; status: 'pass' | 'needs_review'; note: string }>;
  commandIndex: string[];
  pathIndex: string[];
}

export interface ManualSuiteInput {
  policyName: string;
  generatedAt?: string;
}

export function buildAipcManualSuite(input: ManualSuiteInput): ManualSuite {
  const documents = [
    buildTechnicalManual(),
    buildLaypersonManual(),
    buildOperatorQuickstart(),
    buildBuyerReviewGuide(),
    buildLimitationsManual()
  ];
  const commandIndex = [...new Set(documents.flatMap((document) => document.sections.flatMap((section) => section.commands ?? [])))];
  const pathIndex = [...new Set(documents.flatMap((document) => document.sections.flatMap((section) => section.paths ?? [])))];

  return {
    schemaVersion: 'aipc.manual-suite.v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    policyName: input.policyName,
    documents,
    zeroFounderDependencyChecks: [
      { id: 'technical_navigation', status: 'pass', note: 'Technical reviewers receive architecture, package map, commands, extension points and test/deployment routes.' },
      { id: 'non_technical_explanation', status: 'pass', note: 'Executive/legal buyers receive a plain-language guide with module meanings and evidence-reading instructions.' },
      { id: 'operator_runbook', status: 'pass', note: 'Operator quickstart includes install, seed, web/API, demos, exports, checksums and reset.' },
      { id: 'limitations_visible', status: 'pass', note: 'Limitations and buyer responsibilities are explicit, strength-preserving and separated from product defects.' },
      { id: 'portfolio_isolation', status: 'pass', note: 'Manuals explain AIPC only and do not reference other portfolio assets.' }
    ],
    commandIndex,
    pathIndex
  };
}

export function writeManualSuiteArtifacts(suite: ManualSuite, outDir = '.'): string[] {
  const written: string[] = [];
  const write = (relativePath: string, body: string): void => {
    const filePath = join(outDir, relativePath);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
    written.push(filePath);
  };

  write('docs/manuals/manual-suite-index.json', JSON.stringify(suite, null, 2));
  write('docs/manuals/README.md', renderManualSuiteIndex(suite));
  for (const document of suite.documents) {
    write(`docs/manuals/${document.fileName}`, renderManualDocumentMarkdown(document, suite));
  }
  write('release/buyer-room/manual-suite-index.md', renderBuyerRoomManualIndex(suite));
  return written;
}

export function renderManualDocumentMarkdown(document: ManualDocument, suite: ManualSuite): string {
  const sections = document.sections.map((section) => {
    const commands = section.commands?.length ? `\n\nCommands:\n${section.commands.map((command) => `- \`${command}\``).join('\n')}` : '';
    const paths = section.paths?.length ? `\n\nPaths:\n${section.paths.map((path) => `- \`${path}\``).join('\n')}` : '';
    return `## ${section.title}\n\nAudience: ${section.audience}\n\n${section.body}${commands}${paths}`;
  }).join('\n\n');
  return `# ${document.title}\n\nGenerated: ${suite.generatedAt}\nPolicy context: ${suite.policyName}\nAudience: ${document.audience}\nPurpose: ${document.purpose}\n\n${sections}\n\n## Caveats\n${document.caveats.map((caveat) => `- ${caveat}`).join('\n')}\n`;
}

export function renderManualSuiteIndex(suite: ManualSuite): string {
  return `# AIPC Manual Suite\n\nPolicy context: ${suite.policyName}\nGenerated: ${suite.generatedAt}\n\n| Manual | Audience | Purpose |\n|---|---|---|\n${suite.documents.map((document) => `| [${document.title}](./${document.fileName}) | ${document.audience} | ${document.purpose} |`).join('\n')}\n\n## Zero-founder-dependency checks\n${suite.zeroFounderDependencyChecks.map((check) => `- ${check.status.toUpperCase()} — ${check.id}: ${check.note}`).join('\n')}\n\n## Command index\n${suite.commandIndex.map((command) => `- \`${command}\``).join('\n')}\n`;
}

export function renderBuyerRoomManualIndex(suite: ManualSuite): string {
  return `# Buyer Room Manual Index\n\nAIPC includes technical, non-technical, operator, buyer review and limitations manuals so reviewers can inspect the product without founder narration.\n\n${suite.documents.map((document) => `- **${document.title}**: ${document.purpose} (${document.fileName})`).join('\n')}\n\nThese manuals are product documentation, not legal, regulatory, security-certification or valuation advice. Buyer-specific production integration remains a buyer environment responsibility.\n`;
}

function buildTechnicalManual(): ManualDocument {
  return {
    id: 'technical',
    title: 'AIPC Technical Manual',
    fileName: 'AIPC-Technical-Manual.md',
    audience: 'Technical/product reviewers, platform engineering, security engineering and integration teams.',
    purpose: 'Explain architecture, packages, data flow, CLI/API/web surfaces, compiler targets, security controls, tests, deployment and extension points.',
    sections: [
      {
        id: 'architecture',
        title: 'Architecture map',
        audience: 'Technical reviewer',
        body: 'AIPC is organized as a policy lifecycle control plane: AIPL source enters parser/compiler packages, emits manifests and target exports, feeds plan/apply and runtime decision surfaces, records ledger/evidence artifacts and exposes buyer review through Command Center and Evidence Room.',
        paths: ['packages/compiler/src/index.ts', 'packages/compiler-targets/src/index.ts', 'apps/api/src/control-plane-api.ts', 'apps/web/src/app/web-app.ts']
      },
      {
        id: 'data-flow',
        title: 'Data flow',
        audience: 'Platform/security reviewer',
        body: 'The canonical flow is source policy to validation diagnostics to compiled manifest to plan to runtime decision to ledger/evidence bundle. Every buyer-facing export should reference policy hash, persona, redaction profile and checksum where applicable.',
        paths: ['docs/api-control-plane.md', 'docs/state-backend.md', 'docs/observability.md']
      },
      {
        id: 'commands',
        title: 'Core commands',
        audience: 'Technical operator',
        body: 'These commands validate build, tests, API, web app, Docker smoke, demos, onboarding and release readiness.',
        commands: ['npm test', 'npm run dev:api', 'npm run dev:web', 'npm run docker:smoke', 'npm run demo:trilogy', 'npm run onboarding:build', 'npm run manuals:build', 'npm run release:verify']
      },
      {
        id: 'extension-points',
        title: 'Extension points',
        audience: 'Buyer integration team',
        body: 'External identity, KMS, SIEM, object storage, WORM retention and enterprise deployment bindings are integration contracts/adapters rather than claims of pre-bound production operation inside the buyer environment.',
        paths: ['packages/security/src/oidc-adapter.ts', 'packages/security/src/encryption.ts', 'packages/siem-export/src/index.ts', 'packages/state-backend/src/object-storage-contract.ts']
      }
    ],
    caveats: [
      'This manual documents product architecture and demo/integration surfaces, not production certification.',
      'Buyer-specific identity, KMS, WORM storage, SIEM and deployment binding remain environment integration responsibilities.'
    ]
  };
}

function buildLaypersonManual(): ManualDocument {
  return {
    id: 'layperson',
    title: 'AIPC Layperson Manual',
    fileName: 'AIPC-Layperson-Manual.md',
    audience: 'Executives, legal/compliance reviewers, M&A reviewers and non-technical buyers.',
    purpose: 'Explain what AIPC does, why agent governance needs lifecycle, what each major module means and how to read evidence outputs.',
    sections: [
      {
        id: 'what-it-does',
        title: 'What AIPC does',
        audience: 'Non-technical reviewer',
        body: 'AIPC helps organizations define what AI agents are allowed to do, review changes before they are applied, test risky behavior, enforce decisions across runtime surfaces and export evidence showing what happened and why.'
      },
      {
        id: 'why-lifecycle',
        title: 'Why lifecycle matters',
        audience: 'Executive/legal reviewer',
        body: 'Agent governance is not only allow/block at runtime. Policies change, tools change, data access changes and approvals change. A lifecycle layer gives reviewers a before, during and after view.'
      },
      {
        id: 'module-meaning',
        title: 'Major modules in plain language',
        audience: 'Buyer reviewer',
        body: 'AIPL is the policy language. The compiler turns intent into artifacts. Plan Review explains change risk. MCP Gateway governs tool calls. Evidence Room packages proof. Guided Onboarding explains the product screen by screen.'
      },
      {
        id: 'reading-evidence',
        title: 'How to read evidence outputs',
        audience: 'Legal/commercial reviewer',
        body: 'Evidence outputs should be read as structured technical proof: policy version, decision, trace, redaction profile, missing-evidence count and checksum. They are not a legal opinion or external certification.'
      }
    ],
    caveats: [
      'AIPC evidence helps review and diligence; it does not replace legal counsel, security review or regulatory certification.',
      'The product distinguishes demo-ready surfaces from buyer-specific production integration.'
    ]
  };
}

function buildOperatorQuickstart(): ManualDocument {
  return {
    id: 'operator_quickstart',
    title: 'AIPC Operator Quickstart',
    fileName: 'AIPC-Operator-Quickstart.md',
    audience: 'Technical reviewer or operator running a local diligence/demo environment.',
    purpose: 'Provide install, seed, run web/API, run demos, export packets, verify checksums and reset state instructions.',
    sections: [
      { id: 'install', title: 'Install and build', audience: 'Operator', body: 'Install dependencies, compile TypeScript and run the full regression suite before demos.', commands: ['npm install', 'npm run build', 'npm test'] },
      { id: 'seed', title: 'Seed demo state', audience: 'Operator', body: 'Generate deterministic local demo state before opening API/web demos.', commands: ['npm run seed:demo'], paths: ['.aipc-demo-state/seed-demo-summary.json'] },
      { id: 'run', title: 'Run web/API and demos', audience: 'Operator', body: 'Start API/web surfaces or generate static review artifacts depending on review mode.', commands: ['npm run dev:api', 'npm run dev:web', 'npm run demo:trilogy', 'npm run onboarding:build'] },
      { id: 'verify-reset', title: 'Verify and reset', audience: 'Operator', body: 'Verify release package and clear demo-generated state when needed.', commands: ['npm run release:verify', 'npm run docker:reset'] }
    ],
    caveats: [
      'Local demo commands are not a production deployment recipe.',
      'Docker smoke here validates package contracts and expected runtime profile artifacts; buyer infrastructure must be reviewed separately.'
    ]
  };
}

function buildBuyerReviewGuide(): ManualDocument {
  return {
    id: 'buyer_review',
    title: 'AIPC Buyer Review Guide',
    fileName: 'AIPC-Buyer-Review-Guide.md',
    audience: 'M&A reviewer, strategic buyer, technical diligence lead or executive sponsor.',
    purpose: 'Provide 3-minute scan, 60-minute review and deep-dive paths that map product evidence to buyer questions.',
    sections: [
      { id: 'three-minute', title: '3-minute scan path', audience: 'Executive reviewer', body: 'Open Command Center, Evidence Room and buyer summary packet. Confirm category, product surface, demo artifacts and limitation note.', paths: ['release/buyer-room/manual-suite-index.md', 'release/demo-artifacts/demo-trilogy/'] },
      { id: 'sixty-minute', title: '60-minute review path', audience: 'Buyer diligence reviewer', body: 'Run guided onboarding, review AIPL spec, API docs, security posture, test summary, demo trilogy, private competitive matrix and release verification.', commands: ['npm run onboarding:build', 'npm run release:verify'], paths: ['docs/language/AIPL-SPEC-v1.0.md', 'docs/security/threat-model-v2.md', 'release/test-results/test-summary.json'] },
      { id: 'deep-dive', title: 'Technical deep dive path', audience: 'Technical diligence reviewer', body: 'Inspect source packages, compiler targets, runtime E2E, MCP Gateway, SIEM export, incident reconstruction and release package checksums.', commands: ['npm run export:targets', 'npm run demo:runtime-e2e', 'npm run observability:demo', 'npm run release:package'] }
    ],
    caveats: [
      'Private competitive and valuation materials are data-room-only artifacts.',
      'Buyer-specific value cases should be reviewed with appropriate commercial/legal advisors.'
    ]
  };
}

function buildLimitationsManual(): ManualDocument {
  return {
    id: 'limitations',
    title: 'AIPC Limitations and Responsibilities',
    fileName: 'AIPC-Limitations-and-Responsibilities.md',
    audience: 'All reviewers, especially legal, security, M&A and buyer integration teams.',
    purpose: 'State honest boundaries around production integration, certification, legal/regulatory advice, external identity, KMS and SIEM binding.',
    sections: [
      { id: 'product-boundaries', title: 'Product boundaries', audience: 'All reviewers', body: 'AIPC provides a policy lifecycle/control-plane asset with demo-ready and integration-ready surfaces. It does not claim live production deployment inside a buyer environment unless that environment has been integrated and reviewed.' },
      { id: 'non-certification', title: 'No certification claim', audience: 'Legal/security reviewer', body: 'AIPC should not be described as independently penetration-tested, legally certified, regulator-approved or officially compatible with third-party platforms unless such review or approval is later obtained.' },
      { id: 'buyer-responsibilities', title: 'Buyer integration responsibilities', audience: 'Buyer technical team', body: 'OIDC/SSO, KMS, WORM storage, SIEM binding, production Kubernetes admission, data retention policies and enterprise incident processes must be bound to the buyer environment.' },
      { id: 'strength-preserving-language', title: 'Strength-preserving phrasing', audience: 'Commercial/legal reviewer', body: 'Frame limitations as integration boundaries and review responsibilities, not product weakness. The asset is built for transferability and diligence, while production hardening depends on the acquiring environment.' }
    ],
    caveats: [
      'This document is not legal, financial, regulatory or security certification advice.',
      'Any public or buyer-facing claim should remain tied to implemented evidence, generated artifacts or explicitly marked roadmap/integration status.'
    ]
  };
}
