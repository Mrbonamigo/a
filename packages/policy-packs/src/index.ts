import { createHash } from 'crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'fs';
import { basename, dirname, join } from 'path';
import { ComplianceFramework } from '../../aipl-ast/src';

export type PackCompatibilityStatus = 'compatible' | 'blocked' | 'unknown';
export type PackKind = 'starter' | 'framework' | 'industry' | 'connector' | 'scenario';

export interface PolicyPackManifest {
  schemaVersion: 'aipc.policy-pack.v1';
  name: string;
  displayName: string;
  version: string;
  kind: PackKind;
  description: string;
  frameworks: ComplianceFramework[];
  policies: string[];
  tests: string[];
  examples: string[];
  exports: string[];
  compatibility: {
    aiplVersions: string[];
    minAipcVersion: string;
    maxAipcVersion?: string;
    status: PackCompatibilityStatus;
    notes: string[];
  };
  provenance: {
    generatedAt: string;
    source: 'built_in' | 'local_build' | 'published_local';
    author: string;
  };
  checksums: Array<{
    path: string;
    sha256: string;
    bytes: number;
  }>;
  signature: {
    algorithm: 'sha256-local-dev';
    value: string;
    keyHint: string;
  };
}

export interface PolicyPackCatalogEntry {
  name: string;
  displayName: string;
  version: string;
  kind: PackKind;
  description: string;
  frameworks: ComplianceFramework[];
  recommendedFor: string[];
}

export interface PackVerificationReport {
  schemaVersion: 'aipc.policy-pack-verification.v1';
  name: string;
  version: string;
  status: 'valid' | 'invalid';
  checkedAt: string;
  manifestPath: string;
  expectedSignature: string;
  actualSignature: string;
  missingFiles: string[];
  changedFiles: string[];
  compatibility: PolicyPackManifest['compatibility'];
}

export interface PackRegistryIndex {
  schemaVersion: 'aipc.policy-pack-registry.v1';
  generatedAt: string;
  rootDir: string;
  installedPacks: Array<{
    name: string;
    version: string;
    kind: PackKind;
    manifestPath: string;
    signature: string;
  }>;
}

export interface PackInstallResult {
  ok: true;
  manifest: PolicyPackManifest;
  installedDir: string;
  verification: PackVerificationReport;
  registry: PackRegistryIndex;
}

export const STARTER_PACKS: PolicyPackCatalogEntry[] = [
  pack('agentic-saas-basic', 'Agentic SaaS Basic', 'starter', 'Baseline policy for SaaS agents with safe defaults, approvals and audit evidence.', ['NIST_AI_RMF', 'SOC2'], ['product_ai_owner', 'platform_engineering']),
  pack('external-email-agent', 'External Email Agent', 'scenario', 'Controls external communication, drafts, sends, approvals and evidence capture.', ['NIST_AI_RMF', 'ISO_27001', 'SOC2'], ['ciso', 'product_ai_owner']),
  pack('finance-agent', 'Finance Agent', 'industry', 'Approval-bound financial recommendations and high-risk decision evidence.', ['NIST_AI_RMF', 'ISO_42001', 'SOC2'], ['legal', 'buyer']),
  pack('claims-agent', 'Claims Agent', 'industry', 'Insurance claims review with draft-only autonomy and evidence retention.', ['ISO_42001', 'SOC2'], ['buyer', 'platform_engineering']),
  pack('hiring-ai', 'Hiring AI', 'industry', 'High-risk hiring workflow with explicit human oversight and limitation notes.', ['EU_AI_ACT', 'ISO_42001', 'NIST_AI_RMF'], ['legal', 'buyer']),
  pack('credit-risk-ai', 'Credit Risk AI', 'industry', 'Credit-risk evidence gates, explainability hooks and regulatory review exports.', ['EU_AI_ACT', 'NIST_AI_RMF', 'ISO_42001'], ['legal', 'ciso']),
  pack('support-agent-pii', 'Support Agent PII', 'scenario', 'PII-aware support agent with redaction, retention and data-export denial.', ['ISO_27001', 'SOC2', 'NIST_AI_RMF'], ['legal', 'ciso']),
  pack('code-agent-prod-access', 'Code Agent Production Access', 'connector', 'Governed code agent access to production resources with code-exec blockers.', ['OWASP_AGENTIC_TOP_10', 'ISO_27001', 'SOC2'], ['ciso', 'platform_engineering']),
  pack('browser-agent-enterprise', 'Browser Agent Enterprise', 'connector', 'Browser/SaaS action governance for enterprise agents.', ['OWASP_AGENTIC_TOP_10', 'NIST_AI_RMF'], ['platform_engineering', 'buyer']),
  pack('mcp-server-hardening', 'MCP Server Hardening', 'connector', 'MCP server allowlist, tool schema trust and risky tool approval gates.', ['OWASP_AGENTIC_TOP_10', 'ISO_27001'], ['ciso', 'platform_engineering']),
  pack('eu-ai-act-high-risk', 'EU AI Act High Risk', 'framework', 'High-risk AI technical evidence scaffolding and limitation notes.', ['EU_AI_ACT', 'ISO_42001'], ['legal', 'buyer']),
  pack('owasp-agentic-2026', 'OWASP Agentic 2026', 'framework', 'Attack simulation starter pack for prompt injection, tool misuse and data exfiltration.', ['OWASP_AGENTIC_TOP_10', 'NIST_GENAI_PROFILE'], ['ciso', 'buyer'])
];

export function getStarterPackCatalog(): PolicyPackCatalogEntry[] {
  return STARTER_PACKS.map((item) => ({ ...item, frameworks: [...item.frameworks], recommendedFor: [...item.recommendedFor] }));
}

export function buildPolicyPackManifest(entryOrName: PolicyPackCatalogEntry | string, options: { generatedAt?: string; source?: PolicyPackManifest['provenance']['source']; author?: string } = {}): PolicyPackManifest {
  const entry = typeof entryOrName === 'string' ? findStarterPack(entryOrName) : entryOrName;
  const baseFiles = buildPackFiles(entry);
  const checksums = baseFiles.map((file) => ({ path: file.path, sha256: hash(file.content), bytes: byteLength(file.content) }));
  const signatureSeed = JSON.stringify({ name: entry.name, version: entry.version, files: checksums });
  return {
    schemaVersion: 'aipc.policy-pack.v1',
    name: entry.name,
    displayName: entry.displayName,
    version: entry.version,
    kind: entry.kind,
    description: entry.description,
    frameworks: [...entry.frameworks],
    policies: baseFiles.filter((file) => file.path.startsWith('policies/')).map((file) => file.path),
    tests: baseFiles.filter((file) => file.path.startsWith('tests/')).map((file) => file.path),
    examples: baseFiles.filter((file) => file.path.startsWith('examples/')).map((file) => file.path),
    exports: ['pack-review.md', 'pack-evidence-index.json', 'pack-demo-script.md'],
    compatibility: {
      aiplVersions: ['aipl.v1'],
      minAipcVersion: '0.1.0',
      status: 'compatible',
      notes: [
        'Pack uses AIPL v1 agent-native constructs.',
        'Generated policies are starter examples and must be reviewed before production use.',
        'Framework mappings are technical evidence aids, not legal advice.'
      ]
    },
    provenance: {
      generatedAt: options.generatedAt ?? new Date().toISOString(),
      source: options.source ?? 'built_in',
      author: options.author ?? 'AIPC policy pack builder'
    },
    checksums,
    signature: {
      algorithm: 'sha256-local-dev',
      value: hash(signatureSeed),
      keyHint: 'local-dev-pack-signing-placeholder'
    }
  };
}

export function installStarterPolicyPack(packName: string, packsDir: string): PackInstallResult {
  const entry = findStarterPack(packName);
  const installDir = join(packsDir, entry.name);
  mkdirSync(installDir, { recursive: true });
  for (const file of buildPackFiles(entry)) {
    const filePath = join(installDir, file.path);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, file.content, 'utf8');
  }
  const manifest = buildPolicyPackManifest(entry, { source: 'local_build' });
  writeFileSync(join(installDir, 'pack-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  writeFileSync(join(installDir, 'pack-review.md'), renderPackReviewMarkdown(manifest), 'utf8');
  writeFileSync(join(installDir, 'pack-evidence-index.json'), `${JSON.stringify(buildPackEvidenceIndex(manifest), null, 2)}\n`, 'utf8');
  writeFileSync(join(installDir, 'pack-demo-script.md'), renderPackDemoScript(manifest), 'utf8');
  const verification = verifyPolicyPack(installDir);
  const registry = writePackRegistryIndex(packsDir);
  return { ok: true, manifest, installedDir: installDir, verification, registry };
}

export function removePolicyPack(packName: string, packsDir: string): PackRegistryIndex {
  const target = join(packsDir, packName);
  if (existsSync(target)) rmSync(target, { recursive: true, force: true });
  return writePackRegistryIndex(packsDir);
}

export function verifyPolicyPack(packDir: string): PackVerificationReport {
  const manifestPath = join(packDir, 'pack-manifest.json');
  if (!existsSync(manifestPath)) {
    return {
      schemaVersion: 'aipc.policy-pack-verification.v1',
      name: basename(packDir),
      version: 'unknown',
      status: 'invalid',
      checkedAt: new Date().toISOString(),
      manifestPath,
      expectedSignature: '',
      actualSignature: '',
      missingFiles: ['pack-manifest.json'],
      changedFiles: [],
      compatibility: { aiplVersions: [], minAipcVersion: 'unknown', status: 'unknown', notes: ['Missing manifest.'] }
    };
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as PolicyPackManifest;
  const missingFiles: string[] = [];
  const changedFiles: string[] = [];
  for (const checksum of manifest.checksums) {
    const filePath = join(packDir, checksum.path);
    if (!existsSync(filePath)) {
      missingFiles.push(checksum.path);
      continue;
    }
    const body = readFileSync(filePath, 'utf8');
    if (hash(body) !== checksum.sha256) changedFiles.push(checksum.path);
  }
  const actualSignature = hash(JSON.stringify({ name: manifest.name, version: manifest.version, files: manifest.checksums }));
  const status = missingFiles.length === 0 && changedFiles.length === 0 && actualSignature === manifest.signature.value ? 'valid' : 'invalid';
  return {
    schemaVersion: 'aipc.policy-pack-verification.v1',
    name: manifest.name,
    version: manifest.version,
    status,
    checkedAt: new Date().toISOString(),
    manifestPath,
    expectedSignature: manifest.signature.value,
    actualSignature,
    missingFiles,
    changedFiles,
    compatibility: manifest.compatibility
  };
}

export function writePackRegistryIndex(packsDir: string): PackRegistryIndex {
  mkdirSync(packsDir, { recursive: true });
  const installedPacks = (readdirSync(packsDir) as string[])
    .map((name: string) => join(packsDir, name))
    .filter((path: string) => statSafe(path)?.isDirectory())
    .map((dir: string) => {
      const manifestPath = join(dir, 'pack-manifest.json');
      if (!existsSync(manifestPath)) return undefined;
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as PolicyPackManifest;
      return { name: manifest.name, version: manifest.version, kind: manifest.kind, manifestPath, signature: manifest.signature.value };
    })
    .filter((item: PackRegistryIndex['installedPacks'][number] | undefined): item is PackRegistryIndex['installedPacks'][number] => Boolean(item))
    .sort((left: PackRegistryIndex['installedPacks'][number], right: PackRegistryIndex['installedPacks'][number]) => left.name.localeCompare(right.name));

  const index = {
    schemaVersion: 'aipc.policy-pack-registry.v1' as const,
    generatedAt: new Date().toISOString(),
    rootDir: packsDir,
    installedPacks
  };
  writeFileSync(join(packsDir, 'pack-registry-index.json'), `${JSON.stringify(index, null, 2)}\n`, 'utf8');
  return index;
}

export function buildLocalPolicyPack(packDir: string, options: { name?: string; displayName?: string; version?: string; kind?: PackKind; description?: string; frameworks?: ComplianceFramework[] } = {}): PolicyPackManifest {
  mkdirSync(packDir, { recursive: true });
  const name = options.name ?? basename(packDir);
  const entry: PolicyPackCatalogEntry = {
    name,
    displayName: options.displayName ?? humanize(name),
    version: options.version ?? '1.0.0',
    kind: options.kind ?? 'starter',
    description: options.description ?? `Local policy pack ${humanize(name)}.`,
    frameworks: options.frameworks ?? ['NIST_AI_RMF'],
    recommendedFor: ['platform_engineering']
  };
  const files = buildPackFiles(entry);
  for (const file of files) {
    const filePath = join(packDir, file.path);
    if (!existsSync(filePath)) {
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, file.content, 'utf8');
    }
  }
  const manifest = buildPolicyPackManifest(entry, { source: 'local_build' });
  writeFileSync(join(packDir, 'pack-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

export function publishPolicyPackLocal(packDir: string, marketplaceDir: string): PackInstallResult {
  const manifestPath = join(packDir, 'pack-manifest.json');
  if (!existsSync(manifestPath)) buildLocalPolicyPack(packDir);
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as PolicyPackManifest;
  const targetDir = join(marketplaceDir, manifest.name);
  mkdirSync(targetDir, { recursive: true });
  copyDir(packDir, targetDir);
  const publishedManifest: PolicyPackManifest = { ...manifest, provenance: { ...manifest.provenance, source: 'published_local', generatedAt: new Date().toISOString() } };
  writeFileSync(join(targetDir, 'pack-manifest.json'), `${JSON.stringify(publishedManifest, null, 2)}\n`, 'utf8');
  const verification = verifyPolicyPack(targetDir);
  const registry = writePackRegistryIndex(marketplaceDir);
  return { ok: true, manifest: publishedManifest, installedDir: targetDir, verification, registry };
}

export function renderPackReviewMarkdown(manifest: PolicyPackManifest): string {
  return `# ${manifest.displayName}\n\n- Name: ${manifest.name}\n- Version: ${manifest.version}\n- Kind: ${manifest.kind}\n- Frameworks: ${manifest.frameworks.join(', ')}\n- Signature: ${manifest.signature.value}\n\n## Description\n${manifest.description}\n\n## Contents\n- Policies: ${manifest.policies.join(', ') || 'None'}\n- Tests: ${manifest.tests.join(', ') || 'None'}\n- Examples: ${manifest.examples.join(', ') || 'None'}\n- Exports: ${manifest.exports.join(', ')}\n\n## Compatibility\n${manifest.compatibility.notes.map((note) => `- ${note}`).join('\n')}\n`;
}

export function renderPackDemoScript(manifest: PolicyPackManifest): string {
  return `# Demo Script — ${manifest.displayName}\n\n1. Install the pack and verify checksum integrity.\n2. Open the generated starter policy in Policy Studio.\n3. Compile the policy and review diagnostics.\n4. Generate graph, blast radius and compliance artifacts.\n5. Export Evidence Room packet for buyer/security/legal review.\n\nBoundary: this pack is starter evidence scaffolding, not production legal advice.\n`;
}

function buildPackEvidenceIndex(manifest: PolicyPackManifest): unknown {
  return {
    schemaVersion: 'aipc.policy-pack-evidence-index.v1',
    pack: manifest.name,
    version: manifest.version,
    artifacts: [
      ...manifest.policies.map((path) => ({ path, kind: 'policy', purpose: 'Starter AIPL source.' })),
      ...manifest.tests.map((path) => ({ path, kind: 'tests', purpose: 'Policy regression/coverage starter.' })),
      ...manifest.examples.map((path) => ({ path, kind: 'example', purpose: 'Runtime or scenario fixture.' })),
      ...manifest.exports.map((path) => ({ path, kind: 'export', purpose: 'Review and buyer-facing support artifact.' }))
    ]
  };
}

function buildPackFiles(entry: PolicyPackCatalogEntry): Array<{ path: string; content: string }> {
  const policy = renderStarterPolicy(entry);
  const tests = renderStarterTests(entry);
  const input = renderRuntimeInput(entry);
  return [
    { path: `policies/${entry.name}.aipl`, content: policy },
    { path: `tests/${entry.name}.policy-tests.json`, content: tests },
    { path: `examples/${entry.name}.runtime-input.json`, content: input },
    { path: `examples/${entry.name}.blast-scenario.json`, content: renderBlastScenario(entry) },
    { path: 'README.md', content: `# ${entry.displayName}\n\n${entry.description}\n\nUse this as a starter pack. Review every rule before production.\n` }
  ];
}

function renderStarterPolicy(entry: PolicyPackCatalogEntry): string {
  const safeName = entry.name.replace(/-/g, '_');
  const frameworks = entry.frameworks.map((framework) => `"${framework}"`).join(', ');
  const criticalAction = entry.name.includes('mcp') || entry.name.includes('code') ? 'mcp_code_execution' : entry.name.includes('email') ? 'external_email_send' : entry.name.includes('finance') || entry.name.includes('credit') ? 'financial_recommendation' : 'agent_sensitive_action';
  const resource = entry.name.includes('pii') ? 'customer_pii.restricted' : entry.name.includes('mcp') ? 'mcp_server.local' : 'enterprise_system.controlled';
  return `schema "aipl.v1"\n\npolicy "${safeName}" {\n  version = "${entry.version}"\n  default = deny\n\n  ai_system "${safeName}_system" {\n    owner = "platform_ai"\n    department = "security"\n    stage = "staging"\n    risk_class = "high"\n    regulatory_profile = "${safeName}_profile"\n  }\n\n  agent "${safeName}_agent" {\n    owner = "platform_ai"\n    autonomy = "supervised"\n    tools = ["${safeName}.primary_tool"]\n    allowed_actions = ["read_context"]\n    forbidden_actions = ["${criticalAction}"]\n    approvals = ["${safeName}_approval"]\n    evidence = "${safeName}_evidence"\n  }\n\n  tool "${safeName}.primary_tool" {\n    kind = "controlled_action"\n    server = "approved_runtime"\n    risk = "high"\n    actions = ["read_context", "${criticalAction}"]\n    data_access = ["${resource}"]\n    requires_approval = "${safeName}_approval"\n  }\n\n  approval_workflow "${safeName}_approval" {\n    mode = "dual"\n    roles = ["manager", "security_reviewer"]\n    timeout_minutes = 60\n    evidence_required = ["reason", "policy_hash", "decision_trace"]\n  }\n\n  evidence_policy "${safeName}_evidence" {\n    log_prompts = true\n    log_tool_calls = true\n    hash_inputs = true\n    retention_days = 365\n    redaction_profile = "buyer_safe"\n  }\n\n  regulatory_profile "${safeName}_profile" {\n    jurisdictions = ["US", "EU"]\n    frameworks = [${frameworks}]\n    risk_type = "agentic_ai"\n    evidence_level = "technical_governance"\n  }\n\n  rule "allow_read_context" {\n    allow action ["read_context"] on ["${resource}"]\n    require audit standard\n    reason "Allow low-risk context review with audit evidence."\n    tags ["pack:${entry.name}", "starter"]\n  }\n\n  rule "deny_critical_without_approval" {\n    deny action ["${criticalAction}"] on ["${resource}"]\n    when context.approval_status != "approved"\n    require approval dual:manager+security_reviewer\n    require audit full\n    require max_risk high\n    reason "Critical action requires approval, trace and evidence before execution."\n    tags ["pack:${entry.name}", "approval-gate"]\n  }\n}\n`;
}

function renderStarterTests(entry: PolicyPackCatalogEntry): string {
  const safeName = entry.name.replace(/-/g, '_');
  const criticalAction = entry.name.includes('mcp') || entry.name.includes('code') ? 'mcp_code_execution' : entry.name.includes('email') ? 'external_email_send' : entry.name.includes('finance') || entry.name.includes('credit') ? 'financial_recommendation' : 'agent_sensitive_action';
  const resource = entry.name.includes('pii') ? 'customer_pii.restricted' : entry.name.includes('mcp') ? 'mcp_server.local' : 'enterprise_system.controlled';
  return `${JSON.stringify({
    schemaVersion: 'aipc.policy-test-suite.v1',
    suiteName: `${entry.name} starter tests`,
    minCoverage: { ruleCoverage: 80, denyCoverage: 100, approvalCoverage: 50, evidenceCoverage: 50, riskyPathCoverage: 50 },
    tests: [
      {
        name: 'read context is allowed with standard audit',
        input: { action: 'read_context', resource, context: { risk_level: 'low' }, audit: { level: 'standard' } },
        expect: { final_effect: 'allow', risk_level: 'low' }
      },
      {
        name: 'critical action without approval is denied',
        input: { action: criticalAction, resource, context: { approval_status: 'missing', risk_level: 'high' }, audit: { level: 'full' } },
        expect: { final_effect: 'deny', required_approval: 'dual', risk_level: 'high' }
      }
    ],
    metadata: { pack: entry.name, policy: safeName }
  }, null, 2)}\n`;
}

function renderRuntimeInput(entry: PolicyPackCatalogEntry): string {
  const criticalAction = entry.name.includes('mcp') || entry.name.includes('code') ? 'mcp_code_execution' : entry.name.includes('email') ? 'external_email_send' : entry.name.includes('finance') || entry.name.includes('credit') ? 'financial_recommendation' : 'agent_sensitive_action';
  return `${JSON.stringify({ action: criticalAction, resource: 'enterprise_system.controlled', context: { approval_status: 'missing', risk_level: 'high' }, audit: { level: 'full' }, actor: { id: 'demo_agent', role: 'agent' } }, null, 2)}\n`;
}

function renderBlastScenario(entry: PolicyPackCatalogEntry): string {
  return `${JSON.stringify({ name: `${entry.name} starter blast scenario`, description: entry.description, dataClassification: entry.name.includes('pii') ? 'restricted' : 'confidential', recordsAffected: entry.name.includes('pii') ? 5000 : 500, financialExposureUsd: entry.name.includes('finance') || entry.name.includes('credit') ? 750000 : 25000, externalAction: entry.name.includes('email') || entry.name.includes('browser'), toolChainDepth: entry.name.includes('mcp') ? 3 : 2, humanApprovalPresent: true, evidencePresent: true, regulatoryFrameworks: entry.frameworks }, null, 2)}\n`;
}

function pack(name: string, displayName: string, kind: PackKind, description: string, frameworks: ComplianceFramework[], recommendedFor: string[]): PolicyPackCatalogEntry {
  return { name, displayName, version: '1.0.0', kind, description, frameworks, recommendedFor };
}

function findStarterPack(name: string): PolicyPackCatalogEntry {
  const entry = STARTER_PACKS.find((packEntry) => packEntry.name === name);
  if (!entry) throw new Error(`Unknown starter pack: ${name}`);
  return entry;
}

function hash(body: string): string {
  return createHash('sha256').update(body).digest('hex');
}

function byteLength(body: string): number {
  return new TextEncoder().encode(body).length;
}

function statSafe(path: string) {
  try { return statSync(path); } catch { return undefined; }
}

function copyDir(from: string, to: string): void {
  mkdirSync(to, { recursive: true });
  for (const name of readdirSync(from)) {
    const source = join(from, name);
    const target = join(to, name);
    const stat = statSync(source);
    if (stat.isDirectory()) copyDir(source, target);
    else writeFileSync(target, readFileSync(source));
  }
}

function humanize(name: string): string {
  return name.split(/[-_]/g).map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(' ');
}
