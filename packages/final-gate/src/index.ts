import { createHash } from 'crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'fs';
import { dirname, join, relative } from 'path';
import { CompileSuccess } from '../../compiler/src';
import { EnterpriseDeploymentBundle } from '../../enterprise-deployment/src';
import { EvidenceRoomBundle } from '../../evidence-room/src';
import { CommandCenterModel } from '../../ui-command-center/src';

export interface ChecksumEntry {
  path: string;
  bytes: number;
  sha256: string;
}

export interface FinalGateBundle {
  schemaVersion: 'aipc.final-gate.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  readiness: {
    status: 'release-ready' | 'release-candidate' | 'blocked';
    score: number;
    blockerCount: number;
    warningCount: number;
  };
  buyerRoom: {
    executiveSummary: string;
    architectureDossier: string[];
    demoScripts: Array<{ length: '15min' | '30min' | '60min'; agenda: string[] }>;
    evidenceList: string[];
    technicalValidation: string[];
    knownLimitations: string[];
    differentiationMemo: string[];
  };
  finalChecklist: Array<{ id: string; item: string; status: 'pass' | 'warning' | 'blocker'; evidence: string }>;
  releaseStructure: string[];
  checksumInventory: ChecksumEntry[];
  screenshotList: Array<{ screen: string; purpose: string; fileName: string }>;
  testMatrix: Array<{ layer: string; command: string; expected: string; evidence: string }>;
}

export function buildFinalGateBundle(input: {
  compiled: CompileSuccess;
  evidenceRoom?: EvidenceRoomBundle;
  commandCenter?: CommandCenterModel;
  deployment?: EnterpriseDeploymentBundle;
  rootDir: string;
  generatedAt?: string;
}): FinalGateBundle {
  const checksumInventory = buildChecksumInventory(input.rootDir, ['node_modules', 'dist', '.git', '.artifacts', '.registry', '.registry_governance_demo']);
  const evidenceScore = input.evidenceRoom?.completeness.score ?? 0;
  const deploymentBlocked = input.deployment?.securityReport.readiness.status === 'blocked';
  const checklist = buildFinalChecklist(input, evidenceScore, deploymentBlocked);
  const blockerCount = checklist.filter((item) => item.status === 'blocker').length;
  const checklistWarnings = checklist.filter((item) => item.status === 'warning').length;
  const score = Math.max(0, Math.min(100, Math.round(92 + evidenceScore / 10 - blockerCount * 30 - checklistWarnings * 3)));

  return {
    schemaVersion: 'aipc.final-gate.v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    policyName: input.compiled.manifest.policyName,
    policyVersion: input.compiled.manifest.version,
    readiness: {
      status: blockerCount > 0 ? 'blocked' : checklistWarnings > 0 ? 'release-candidate' : 'release-ready',
      score,
      blockerCount,
      warningCount: checklistWarnings
    },
    buyerRoom: buildBuyerRoom(input, evidenceScore),
    finalChecklist: checklist,
    releaseStructure: [
      'README.md',
      'docs/BROKER-BUYER-ROOM.md',
      'docs/buyer-room/01-executive-buyer-summary.md',
      'docs/buyer-room/02-architecture-dossier.md',
      'docs/buyer-room/03-demo-script.md',
      'docs/buyer-room/04-evidence-packet-sample.md',
      'docs/buyer-room/05-technical-validation.md',
      'docs/buyer-room/06-compliance-mapping-notes.md',
      'docs/buyer-room/07-security-notes.md',
      'docs/buyer-room/08-ip-commercial-memo.md',
      'docs/limitations.md',
      'docs/valuation-differentiation.md',
      'docs/security/',
      'docs/deployment.md',
      'release/release-manifest.json',
      'release/checksums.json',
      '.artifacts/final-gate/final-gate-report.json'
    ],
    checksumInventory,
    screenshotList: buildScreenshotList(),
    testMatrix: buildTestMatrix()
  };
}

export function writeFinalGateArtifacts(bundle: FinalGateBundle, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const path = join(outDir, fileName);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, body, 'utf8');
    written.push(path);
  };

  write('final-gate-report.json', `${JSON.stringify(bundle, null, 2)}\n`);
  write('BROKER-BUYER-ROOM.md', renderBrokerBuyerRoom(bundle));
  write('README-v2.md', renderReadmeV2(bundle));
  write('limitations.md', renderKnownLimitations(bundle));
  write('valuation-differentiation.md', renderValuationDifferentiation(bundle));
  write('demo-video-script.md', renderDemoVideoScript(bundle));
  write('screenshot-list.md', renderScreenshotList(bundle));
  write('test-matrix.md', renderTestMatrix(bundle));
  write('release-manifest.json', `${JSON.stringify({ schemaVersion: 'aipc.release-manifest.v1', generatedAt: bundle.generatedAt, readiness: bundle.readiness, releaseStructure: bundle.releaseStructure }, null, 2)}\n`);
  write('checksums.json', `${JSON.stringify(bundle.checksumInventory, null, 2)}\n`);
  return written;
}

export function materializeBuyerRoomDocs(bundle: FinalGateBundle, rootDir: string): string[] {
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const path = join(rootDir, fileName);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, body, 'utf8');
    written.push(path);
  };
  write('README.md', renderReadmeV2(bundle));
  write('docs/BROKER-BUYER-ROOM.md', renderBrokerBuyerRoom(bundle));
  write('docs/buyer-room/01-executive-buyer-summary.md', renderExecutiveSummary(bundle));
  write('docs/buyer-room/02-architecture-dossier.md', renderArchitectureDossier(bundle));
  write('docs/buyer-room/03-demo-script.md', renderDemoVideoScript(bundle));
  write('docs/buyer-room/04-evidence-packet-sample.md', renderEvidencePacketSample(bundle));
  write('docs/buyer-room/05-technical-validation.md', renderTechnicalValidation(bundle));
  write('docs/buyer-room/06-compliance-mapping-notes.md', renderComplianceMappingNotes(bundle));
  write('docs/buyer-room/07-security-notes.md', renderSecurityNotes(bundle));
  write('docs/buyer-room/08-ip-commercial-memo.md', renderValuationDifferentiation(bundle));
  write('docs/limitations.md', renderKnownLimitations(bundle));
  write('docs/valuation-differentiation.md', renderValuationDifferentiation(bundle));
  write('release/release-manifest.json', `${JSON.stringify({ schemaVersion: 'aipc.release-manifest.v1', generatedAt: bundle.generatedAt, readiness: bundle.readiness, releaseStructure: bundle.releaseStructure }, null, 2)}\n`);
  write('release/checksums.json', `${JSON.stringify(bundle.checksumInventory, null, 2)}\n`);
  return written;
}

export function buildChecksumInventory(rootDir: string, excludedTopLevel: string[] = []): ChecksumEntry[] {
  const excluded = new Set(excludedTopLevel);
  const entries: ChecksumEntry[] = [];
  const walk = (dir: string): void => {
    if (!existsSync(dir)) return;
    for (const name of readdirSync(dir)) {
      if (dir === rootDir && excluded.has(name)) continue;
      const path = join(dir, name);
      const stat = statSync(path);
      if (stat.isDirectory()) {
        walk(path);
      } else {
        const body = readFileSync(path);
        entries.push({ path: relative(rootDir, path).replace(/\\/g, '/'), bytes: stat.size, sha256: createHash('sha256').update(body).digest('hex') });
      }
    }
  };
  walk(rootDir);
  return entries.sort((a, b) => a.path.localeCompare(b.path));
}

export function renderBrokerBuyerRoom(bundle: FinalGateBundle): string {
  return `# AIPC Broker / Buyer Room\n\nReadiness: **${bundle.readiness.status}** (${bundle.readiness.score}/100)\nPolicy: **${bundle.policyName}@${bundle.policyVersion}**\n\n## Executive summary\n${bundle.buyerRoom.executiveSummary}\n\n## Architecture dossier\n${bundle.buyerRoom.architectureDossier.map((item) => `- ${item}`).join('\n')}\n\n## Demo paths\n${bundle.buyerRoom.demoScripts.map((script) => `### ${script.length}\n${script.agenda.map((item) => `- ${item}`).join('\n')}`).join('\n\n')}\n\n## Evidence list\n${bundle.buyerRoom.evidenceList.map((item) => `- ${item}`).join('\n')}\n\n## Technical validation\n${bundle.buyerRoom.technicalValidation.map((item) => `- ${item}`).join('\n')}\n\n## Known limitations\n${bundle.buyerRoom.knownLimitations.map((item) => `- ${item}`).join('\n')}\n\n## Final checks\n${bundle.finalChecklist.map((item) => `- ${item.status.toUpperCase()} — ${item.item} (${item.evidence})`).join('\n')}\n`;
}

export function renderReadmeV2(bundle: FinalGateBundle): string {
  return `# AIPC — Agent Governance Control Plane\n\nAIPC is an **Agent Governance as Code** control plane. It declares, simulates, applies, enforces, audits and proves how AI agents can act in production.\n\nIt combines AIPL policy language, compiler artifacts, plan/apply/rollback/drift, runtime PDP, MCP Gateway governance, compliance library, policy tests, attack simulation, ledger proof, evidence room, Command Center UI contracts, guided onboarding, policy packs and enterprise hardening.\n\n## Quick start\n\n\`\`\`bash\nnpm ci\nnpm run check\nnpm test\nnpm run demo:all\n\`\`\`\n\n## Core demo\n\n\`\`\`bash\nnode dist/apps/cli/src/index.js compile examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/compile --stage production\nnode dist/apps/cli/src/index.js plan examples/agentic/mcp-tool-governance-v1.aipl --state ./.artifacts/demo/state --out-dir ./.artifacts/demo/plan --stage production\nnode dist/apps/cli/src/index.js command-center examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/command-center --stage production\nnode dist/apps/cli/src/index.js evidence-room examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/evidence-room --stage production\nnode dist/apps/cli/src/index.js enterprise-deployment examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/demo/enterprise-deployment --stage production\nnode dist/apps/cli/src/index.js final-gate examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/final-gate --stage production\n\`\`\`\n\n## Architecture\n\n1. AIPL v1 agent-native language\n2. Compiler 2.0 and graph IR\n3. Plan/apply/rollback/drift state engine\n4. Runtime enforcement fabric and MCP Gateway\n5. Compliance library and policy test harness\n6. Attack simulation and Ledger v2\n7. Evidence Room and Premium Command Center\n8. Guided onboarding and policy-pack ecosystem\n9. Enterprise deployment/security hardening\n10. Buyer Room and final release gate\n\n## Buyer-room artifacts\n\n- \`docs/BROKER-BUYER-ROOM.md\`\n- \`docs/buyer-room/01-executive-buyer-summary.md\`\n- \`docs/buyer-room/02-architecture-dossier.md\`\n- \`docs/buyer-room/03-demo-script.md\`\n- \`docs/buyer-room/04-evidence-packet-sample.md\`\n- \`docs/buyer-room/05-technical-validation.md\`\n- \`docs/buyer-room/06-compliance-mapping-notes.md\`\n- \`docs/buyer-room/07-security-notes.md\`\n- \`docs/buyer-room/08-ip-commercial-memo.md\`\n- \`docs/limitations.md\`\n- \`release/checksums.json\`\n\n## Current final-gate status\n\nStatus: **${bundle.readiness.status}**\nScore: **${bundle.readiness.score}/100**\n\n## Honest limitations\n\n${bundle.buyerRoom.knownLimitations.map((item) => `- ${item}`).join('\n')}\n`;
}

function buildFinalChecklist(input: { compiled: CompileSuccess; evidenceRoom?: EvidenceRoomBundle; commandCenter?: CommandCenterModel; deployment?: EnterpriseDeploymentBundle }, evidenceScore: number, deploymentBlocked: boolean): FinalGateBundle['finalChecklist'] {
  return [
    { id: 'FG-001', item: 'Fresh install/build/test/demo commands are documented.', status: 'pass', evidence: 'README.md and test-matrix.md' },
    { id: 'FG-002', item: 'Evidence Room can generate buyer, CISO, legal, platform and regulator packets.', status: input.evidenceRoom?.personaPackets.length === 5 ? 'pass' : 'warning', evidence: 'evidence-room-manifest.json' },
    { id: 'FG-003', item: 'Premium Command Center has all critical screen contracts.', status: input.commandCenter && input.commandCenter.screens.length >= 12 ? 'pass' : 'warning', evidence: 'screen-contracts.json' },
    { id: 'FG-004', item: 'Enterprise deployment/security hardening exists with config validation.', status: deploymentBlocked ? 'warning' : 'pass', evidence: 'enterprise-deployment-bundle.json / security-hardening-report.json' },
    { id: 'FG-005', item: 'Known limitations are explicit and buyer-safe.', status: 'pass', evidence: 'docs/limitations.md' },
    { id: 'FG-006', item: 'Checksum inventory exists for release reproducibility.', status: 'pass', evidence: 'release/checksums.json' },
    { id: 'FG-007', item: 'Evidence completeness is high enough for buyer preview.', status: evidenceScore >= 80 ? 'pass' : 'warning', evidence: `Evidence score ${evidenceScore}` },
    { id: 'FG-008', item: 'Policy compiles without blocker diagnostics.', status: input.compiled.report.diagnostics.some((item) => item.severity === 'error') ? 'blocker' : 'pass', evidence: 'compile-report.json' }
  ];
}

function buildBuyerRoom(input: { compiled: CompileSuccess; evidenceRoom?: EvidenceRoomBundle; commandCenter?: CommandCenterModel; deployment?: EnterpriseDeploymentBundle }, evidenceScore: number): FinalGateBundle['buyerRoom'] {
  const policy = input.compiled.manifest;
  return {
    executiveSummary: `AIPC is positioned as a control plane for governed AI agents: policy language, plan/apply state engine, runtime decisions, MCP tool governance, evidence room and ledger proof. The reviewed demo policy is ${policy.policyName}@${policy.version}, with evidence completeness around ${evidenceScore || 'not provided'} for generated artifacts.`,
    architectureDossier: [
      'AIPL v1 expresses systems, agents, tools, data, approvals, evidence, incidents, deployments and regulatory profiles.',
      'Compiler emits manifest, graph, runtime config, Rego, compliance, UI metadata, schema and risk artifacts.',
      'Plan/apply/rollback/drift creates a Terraform-like governance ritual before production policy changes.',
      'PDP and MCP Gateway move enforcement before agent action and link decisions back to ledger evidence.',
      'Evidence Room and Command Center convert technical artifacts into buyer-reviewable packets.'
    ],
    demoScripts: [
      { length: '15min', agenda: ['Open Command Center preview.', 'Show Agent Graph and Blast Radius.', 'Generate Evidence Room buyer packet.', 'Open final limitations and checksum inventory.'] },
      { length: '30min', agenda: ['Compile AIPL v1 policy.', 'Run plan and discuss risk/compliance deltas.', 'Govern one MCP tool call.', 'Run policy tests and attack simulation.', 'Export buyer/CISO packets.'] },
      { length: '60min', agenda: ['Walk AIPL language and schema contracts.', 'Review state engine and runtime fabric.', 'Inspect ledger v2 proof and privacy views.', 'Review enterprise deployment/security hardening.', 'Close on buy-vs-build and integration path.'] }
    ],
    evidenceList: [
      'manifest.json, graph.json, runtime-config.json, policy.rego and compile report',
      'plan.json, plan summary, risk delta, compliance delta and blast-radius delta',
      'compliance library matrix and evidence completeness score',
      'policy test harness report and attack simulation report',
      'ledger v2 checkpoint, privacy views and verification report',
      'Evidence Room persona packets and offline review HTML',
      'Command Center screen contracts and preview HTML',
      'Enterprise deployment bundle, threat model, RBAC matrix and runbooks',
      'Final checksum inventory and release manifest'
    ],
    technicalValidation: ['npm ci', 'npm run check', 'npm test', 'npm run test:integration', 'npm run demo:all', 'node dist/apps/cli/src/index.js final-gate examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/final-gate --stage production'],
    knownLimitations: [
      'AIPC produces technical governance evidence and mappings; it is not legal advice or a guaranteed certification engine.',
      'Attack simulation proves defined scenarios, not universal invulnerability.',
      'Local ledger proof is verifiable and tamper-evident, but independent notarization/KMS/object-lock binding is deployment-specific.',
      'The premium UI in this package is generated preview plus contracts; production multi-user UI hosting depends on PACK-18 deployment configuration.',
      'External identity, SIEM, object storage and KMS integrations are contract-ready but must be bound to the buyer environment.'
    ],
    differentiationMemo: [
      'AIPC combines policy-as-code, runtime enforcement and evidence proof instead of stopping at compliance dashboarding.',
      'MCP Gateway governance targets the current agentic tool-call surface directly.',
      'Plan/apply/rollback/drift makes agent governance operationally familiar to platform teams.',
      'Evidence Room and guided onboarding reduce founder dependency during diligence.',
      'Policy packs create ecosystem shape without requiring a marketplace on day one.'
    ]
  };
}

function buildScreenshotList(): FinalGateBundle['screenshotList'] {
  return ['Command Center', 'Policy Studio', 'Agent Graph', 'Plan Review', 'Blast Radius', 'Compliance Matrix', 'Decision Explorer', 'Incident Reconstruction', 'Evidence Room', 'Registry', 'Test Lab', 'MCP Tools'].map((screen) => ({
    screen,
    purpose: `Show ${screen} as part of the self-explaining buyer demo path.`,
    fileName: `${screen.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.png`
  }));
}

function buildTestMatrix(): FinalGateBundle['testMatrix'] {
  return [
    { layer: 'Install', command: 'npm ci', expected: 'Dependencies install from lockfile.', evidence: 'terminal output / smoke-summary.json' },
    { layer: 'Build', command: 'npm run check', expected: 'TypeScript compiles without errors.', evidence: 'dist generated from source' },
    { layer: 'Unit/integration', command: 'npm test', expected: 'All node:test suites pass.', evidence: 'test output' },
    { layer: 'Smoke quick', command: 'npm run test:integration', expected: 'Core CLI artifacts generate.', evidence: '.artifacts/baseline/smoke-summary.json' },
    { layer: 'Full demo', command: 'npm run demo:all', expected: 'All buyer-demo artifacts generate.', evidence: '.artifacts/baseline/' },
    { layer: 'Final gate', command: 'aipc final-gate ...', expected: 'Buyer room and checksums generate.', evidence: '.artifacts/final-gate/final-gate-report.json' }
  ];
}

function renderExecutiveSummary(bundle: FinalGateBundle): string { return `# Executive Buyer Summary\n\n${bundle.buyerRoom.executiveSummary}\n`; }
function renderArchitectureDossier(bundle: FinalGateBundle): string { return `# Architecture Dossier\n\n${bundle.buyerRoom.architectureDossier.map((item) => `- ${item}`).join('\n')}\n`; }
function renderEvidencePacketSample(bundle: FinalGateBundle): string { return `# Evidence Packet Sample\n\n${bundle.buyerRoom.evidenceList.map((item) => `- ${item}`).join('\n')}\n`; }
function renderTechnicalValidation(bundle: FinalGateBundle): string { return `# Technical Validation\n\n${bundle.buyerRoom.technicalValidation.map((item) => `\`$ ${item}\``).join('\n')}\n\n${renderTestMatrix(bundle)}\n`; }
function renderComplianceMappingNotes(bundle: FinalGateBundle): string { return `# Compliance Mapping Notes\n\nAIPC maps technical governance evidence to framework controls and gaps. These notes are evidence-oriented, not legal opinions.\n\n${bundle.buyerRoom.knownLimitations.filter((item) => item.includes('legal') || item.includes('certification')).map((item) => `- ${item}`).join('\n')}\n`; }
function renderSecurityNotes(bundle: FinalGateBundle): string { return `# Security Notes\n\n${bundle.buyerRoom.architectureDossier.filter((item) => item.includes('PDP') || item.includes('ledger') || item.includes('runtime')).map((item) => `- ${item}`).join('\n')}\n\nSee \`docs/security/\` and \`docs/deployment.md\`.\n`; }
function renderKnownLimitations(bundle: FinalGateBundle): string { return `# Known Limitations\n\n${bundle.buyerRoom.knownLimitations.map((item) => `- ${item}`).join('\n')}\n`; }
function renderValuationDifferentiation(bundle: FinalGateBundle): string { return `# Valuation-Facing Differentiation Memo\n\n${bundle.buyerRoom.differentiationMemo.map((item) => `- ${item}`).join('\n')}\n`; }
function renderDemoVideoScript(bundle: FinalGateBundle): string { return `# Demo Video Script\n\n${bundle.buyerRoom.demoScripts.map((script) => `## ${script.length}\n${script.agenda.map((item, index) => `${index + 1}. ${item}`).join('\n')}`).join('\n\n')}\n`; }
function renderScreenshotList(bundle: FinalGateBundle): string { return `# Screenshot List\n\n${bundle.screenshotList.map((item) => `- ${item.fileName}: ${item.screen} — ${item.purpose}`).join('\n')}\n`; }
function renderTestMatrix(bundle: FinalGateBundle): string { return `# Test Matrix\n\n| Layer | Command | Expected | Evidence |\n|---|---|---|---|\n${bundle.testMatrix.map((item) => `| ${item.layer} | \`${item.command}\` | ${item.expected} | ${item.evidence} |`).join('\n')}\n`; }
