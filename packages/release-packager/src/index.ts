import { createHash } from 'crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { dirname, join, relative } from 'path';

export interface HygieneFileEntry {
  path: string;
  bytes: number;
  loc: number;
  sha256: string;
}

export interface RepositoryHygieneReport {
  schemaVersion: 'aipc.repository-hygiene.v1';
  generatedAt: string;
  rootDir: string;
  summary: {
    fileCount: number;
    loc: number;
    largeFileCount: number;
    duplicateHashCount: number;
    ignoredPathCount: number;
  };
  ignoredTopLevel: string[];
  largeFiles: HygieneFileEntry[];
  duplicateCandidates: Array<{ sha256: string; paths: string[] }>;
  requiredArtifactStatus: Array<{ path: string; status: 'present' | 'missing'; purpose: string }>;
  knownLimitations: string[];
}

export interface ReleasePackagePlan {
  schemaVersion: 'aipc.release-package-plan.v1';
  generatedAt: string;
  releaseRoot: string;
  requiredFiles: Array<{ path: string; status: 'present' | 'missing'; purpose: string }>;
  packageSections: Array<{ name: string; source: string; destination: string; status: 'included' | 'missing' }>;
  blockers: string[];
  warnings: string[];
}

export interface ChecksumV2Entry {
  path: string;
  bytes: number;
  sha256: string;
}

export interface ReleaseVerificationReport {
  schemaVersion: 'aipc.release-verification.v1';
  generatedAt: string;
  readiness: {
    status: 'passed' | 'warning' | 'blocked';
    blockerCount: number;
    warningCount: number;
  };
  checks: Array<{ id: string; status: 'pass' | 'warning' | 'blocker'; message: string; evidence: string }>;
  checksums: ChecksumV2Entry[];
}

export interface ReleasePackageResult {
  schemaVersion: 'aipc.release-package-result.v1';
  generatedAt: string;
  stagingDir: string;
  copiedSections: Array<{ name: string; fileCount: number; bytes: number }>;
  checksumCount: number;
  zipPath?: string;
  zipStatus: 'created-by-external-script' | 'not-created-by-library';
}

const DEFAULT_IGNORES = new Set(['node_modules', 'dist', '.git', '.artifacts', '.registry', '.registry_governance_demo', 'release/package-staging', 'release/source']);
const TEXT_EXTENSIONS = new Set(['.ts', '.js', '.mjs', '.json', '.md', '.aipl', '.yml', '.yaml', '.sql', '.txt', '.html', '.css', '.svg', '.ebnf']);

export function buildRepositoryHygieneReport(rootDir: string, generatedAt = new Date().toISOString()): RepositoryHygieneReport {
  const files = collectFiles(rootDir, DEFAULT_IGNORES);
  const entries = files.map((path) => toHygieneEntry(rootDir, path));
  const largeFiles = entries.filter((entry) => entry.bytes > 500_000).sort((a, b) => b.bytes - a.bytes).slice(0, 25);
  const duplicateCandidates = buildDuplicateCandidates(entries);
  const requiredArtifactStatus = buildRequiredArtifactStatus(rootDir);
  return {
    schemaVersion: 'aipc.repository-hygiene.v1',
    generatedAt,
    rootDir,
    summary: {
      fileCount: entries.length,
      loc: entries.reduce((sum, entry) => sum + entry.loc, 0),
      largeFileCount: largeFiles.length,
      duplicateHashCount: duplicateCandidates.length,
      ignoredPathCount: DEFAULT_IGNORES.size
    },
    ignoredTopLevel: Array.from(DEFAULT_IGNORES).sort(),
    largeFiles,
    duplicateCandidates,
    requiredArtifactStatus,
    knownLimitations: [
      'This hygiene report is deterministic repository review support, not a legal IP audit.',
      'Large generated artifacts may be acceptable when explicitly included in release outputs.',
      'Named buyer/competitor documents require manual factual review before external use.'
    ]
  };
}

export function renderRepositoryHygieneMarkdown(report: RepositoryHygieneReport): string {
  const required = report.requiredArtifactStatus.map((item) => `| ${item.path} | ${item.status} | ${item.purpose} |`).join('\n');
  const large = report.largeFiles.length === 0 ? '- No large files above threshold.' : report.largeFiles.map((item) => `- ${item.path} (${item.bytes} bytes)`).join('\n');
  const duplicates = report.duplicateCandidates.length === 0 ? '- No duplicate file hashes detected in scanned paths.' : report.duplicateCandidates.map((item) => `- ${item.sha256}: ${item.paths.join(', ')}`).join('\n');
  return `# AIPC Repository Hygiene Report\n\nGenerated: ${report.generatedAt}\n\n## Summary\n\n- Files scanned: ${report.summary.fileCount}\n- LOC: ${report.summary.loc}\n- Large files: ${report.summary.largeFileCount}\n- Duplicate hash groups: ${report.summary.duplicateHashCount}\n\n## Required artifact status\n\n| Path | Status | Purpose |\n|---|---|---|\n${required}\n\n## Large files\n\n${large}\n\n## Duplicate candidates\n\n${duplicates}\n\n## Ignored paths\n\n${report.ignoredTopLevel.map((item) => `- ${item}`).join('\n')}\n\n## Known limitations\n\n${report.knownLimitations.map((item) => `- ${item}`).join('\n')}\n`;
}

export function buildReleasePackagePlan(rootDir: string, releaseRoot = 'release/package-staging', generatedAt = new Date().toISOString()): ReleasePackagePlan {
  const requiredFiles = buildRequiredArtifactStatus(rootDir);
  const packageSections = buildPackageSections(rootDir);
  const missingRequired = requiredFiles.filter((item) => item.status === 'missing');
  const missingSections = packageSections.filter((item) => item.status === 'missing');
  return {
    schemaVersion: 'aipc.release-package-plan.v1',
    generatedAt,
    releaseRoot,
    requiredFiles,
    packageSections,
    blockers: missingRequired.map((item) => `Missing required artifact: ${item.path}`),
    warnings: missingSections.map((item) => `Optional package section missing: ${item.source}`)
  };
}

export function renderReleasePackagePlanMarkdown(plan: ReleasePackagePlan): string {
  return `# AIPC Release Package Plan\n\nGenerated: ${plan.generatedAt}\nRelease root: \`${plan.releaseRoot}\`\n\n## Readiness\n\n- Blockers: ${plan.blockers.length}\n- Warnings: ${plan.warnings.length}\n\n## Required files\n\n| Path | Status | Purpose |\n|---|---|---|\n${plan.requiredFiles.map((item) => `| ${item.path} | ${item.status} | ${item.purpose} |`).join('\n')}\n\n## Package sections\n\n| Section | Source | Destination | Status |\n|---|---|---|---|\n${plan.packageSections.map((item) => `| ${item.name} | ${item.source} | ${item.destination} | ${item.status} |`).join('\n')}\n\n## Blockers\n${plan.blockers.length === 0 ? '- None.' : plan.blockers.map((item) => `- ${item}`).join('\n')}\n\n## Warnings\n${plan.warnings.length === 0 ? '- None.' : plan.warnings.map((item) => `- ${item}`).join('\n')}\n`;
}

export function createReleasePackage(rootDir: string, releaseRoot = 'release/package-staging'): ReleasePackageResult {
  const absoluteReleaseRoot = join(rootDir, releaseRoot);
  rmSync(absoluteReleaseRoot, { recursive: true, force: true });
  mkdirSync(absoluteReleaseRoot, { recursive: true });
  const sections = buildPackageSections(rootDir).filter((section) => section.status === 'included');
  const copiedSections: ReleasePackageResult['copiedSections'] = [];

  for (const section of sections) {
    const from = join(rootDir, section.source);
    const to = join(absoluteReleaseRoot, section.destination);
    copyPath(from, to);
    const sectionFiles = collectFiles(to, new Set());
    copiedSections.push({ name: section.name, fileCount: sectionFiles.length, bytes: sectionFiles.reduce((sum, file) => sum + statSync(file).size, 0) });
  }

  const checksums = buildChecksumInventoryV2(absoluteReleaseRoot, []);
  writeFile(join(absoluteReleaseRoot, 'checksums/checksums.json'), JSON.stringify(checksums, null, 2));
  writeFile(join(rootDir, 'release/checksums/checksums.json'), JSON.stringify(checksums, null, 2));
  writeFile(join(rootDir, 'release/transfer-checklist.md'), renderTransferChecklist(sections, checksums.length));
  writeFile(join(rootDir, 'release/package-result.json'), JSON.stringify({ copiedSections, checksumCount: checksums.length }, null, 2));

  return {
    schemaVersion: 'aipc.release-package-result.v1',
    generatedAt: new Date().toISOString(),
    stagingDir: releaseRoot,
    copiedSections,
    checksumCount: checksums.length,
    zipStatus: 'not-created-by-library'
  };
}

export function verifyReleaseReadiness(rootDir: string, options: { writeReport?: boolean } = {}): ReleaseVerificationReport {
  const required = buildRequiredArtifactStatus(rootDir);
  const checks: ReleaseVerificationReport['checks'] = [];
  for (const item of required) {
    checks.push({ id: `REQ-${normalizeId(item.path)}`, status: item.status === 'present' ? 'pass' : 'blocker', message: `${item.path} is ${item.status}`, evidence: item.purpose });
  }
  checks.push(...buildNoLeakageChecks(rootDir));
  checks.push(...buildReleaseScriptChecks(rootDir));

  const blockerCount = checks.filter((item) => item.status === 'blocker').length;
  const warningCount = checks.filter((item) => item.status === 'warning').length;
  const checksums = buildChecksumInventoryV2(rootDir, Array.from(DEFAULT_IGNORES));
  const report: ReleaseVerificationReport = {
    schemaVersion: 'aipc.release-verification.v1',
    generatedAt: new Date().toISOString(),
    readiness: {
      status: blockerCount > 0 ? 'blocked' : warningCount > 0 ? 'warning' : 'passed',
      blockerCount,
      warningCount
    },
    checks,
    checksums
  };
  if (options.writeReport !== false) {
    writeFile(join(rootDir, 'release/final-verification-report.json'), JSON.stringify(report, null, 2));
    writeFile(join(rootDir, 'release/final-verification-report.md'), renderReleaseVerificationMarkdown(report));
  }
  return report;
}

export function renderReleaseVerificationMarkdown(report: ReleaseVerificationReport): string {
  return `# AIPC Release Verification Report\n\nStatus: **${report.readiness.status}**\nBlockers: ${report.readiness.blockerCount}\nWarnings: ${report.readiness.warningCount}\n\n| Check | Status | Message | Evidence |\n|---|---|---|---|\n${report.checks.map((check) => `| ${check.id} | ${check.status} | ${check.message} | ${check.evidence} |`).join('\n')}\n\nChecksum entries: ${report.checksums.length}\n`;
}

export function buildChecksumInventoryV2(rootDir: string, ignoredPaths: string[] = Array.from(DEFAULT_IGNORES)): ChecksumV2Entry[] {
  const ignores = new Set(ignoredPaths);
  return collectFiles(rootDir, ignores).map((path) => {
    const body = readFileSync(path);
    return { path: relative(rootDir, path).replace(/\\/g, '/'), bytes: body.length, sha256: createHash('sha256').update(body).digest('hex') };
  }).sort((a, b) => a.path.localeCompare(b.path));
}

export function renderTransferChecklist(sections: Array<{ name: string; source: string; destination: string; status: string }>, checksumCount: number): string {
  return `# AIPC Transfer Checklist\n\n## Package contents\n${sections.map((section) => `- [x] ${section.name}: \`${section.destination}\``).join('\n')}\n\n## Buyer handoff steps\n- Share package ZIP and checksum inventory.\n- Share README, deployment guide, demo trilogy, security summary, test matrix, and private competitive materials only inside the controlled data room.\n- Ask buyer technical reviewer to run \`npm ci\`, \`npm run build\`, \`npm test\`, \`npm run docker:smoke\`, and \`npm run release:verify\`.\n- Review limitations before any external claim: no certification, no legal advice, no official compatibility unless independently validated.\n- Bind buyer-specific identity, KMS, SIEM, storage, and deployment controls during integration.\n\nChecksum entries: **${checksumCount}**\n`;
}

function buildRequiredArtifactStatus(rootDir: string): RepositoryHygieneReport['requiredArtifactStatus'] {
  const required: Array<{ path: string; purpose: string }> = [
    { path: 'docs/private-competitive/overview.md', purpose: 'Private category matrix and handling rules.' },
    { path: 'docs/private-competitive/runtime-governance.md', purpose: 'Runtime governance battlecard.' },
    { path: 'docs/private-competitive/mcp-gateways.md', purpose: 'MCP gateway battlecard.' },
    { path: 'docs/private-competitive/identity-layers.md', purpose: 'Agent identity battlecard.' },
    { path: 'docs/private-competitive/grc-ai-governance.md', purpose: 'GRC / AI governance battlecard.' },
    { path: 'docs/private-competitive/opa-rego-cedar.md', purpose: 'Policy engine battlecard.' },
    { path: 'docs/private-competitive/buyer-specific-microsoft.md', purpose: 'Microsoft archetype value case.' },
    { path: 'docs/private-competitive/buyer-specific-kyndryl.md', purpose: 'Kyndryl / services archetype value case.' },
    { path: 'docs/private-competitive/buyer-specific-security-platform.md', purpose: 'Security platform archetype value case.' },
    { path: 'docs/private-competitive/standard-option-memo.md', purpose: 'Standard-option category acceleration memo.' },
    { path: 'scripts/release-clean.mjs', purpose: 'Release cleanup command.' },
    { path: 'scripts/release-package.mjs', purpose: 'Release package command.' },
    { path: 'scripts/release-verify.mjs', purpose: 'Release verification command.' },
    { path: 'release/test-results/test-summary.json', purpose: 'Buyer technical confidence.' },
    { path: 'release/security/security-posture-summary.md', purpose: 'CISO/security review.' },
    { path: 'release/demo-artifacts/demo-trilogy/demo-trilogy-package.json', purpose: 'Founder-independent demo package.' },
    { path: 'docs/manuals/AIPC-Technical-Manual.md', purpose: 'Technical reviewer manual.' },
    { path: 'docs/manuals/AIPC-Layperson-Manual.md', purpose: 'Non-technical buyer reviewer manual.' },
    { path: 'docs/onboarding-product-guide.md', purpose: 'Guided onboarding product guide.' },
    { path: 'docs/valuation/AIPC-Valuation-Dossier.md', purpose: 'Private valuation and standard-option thesis.' },
    { path: 'docs/valuation/standard-option-thesis.md', purpose: 'Controlled standard-option memo.' },
    { path: 'docs/valuation/buyer-specific-value-cases.md', purpose: 'Buyer-specific value cases.' },
    { path: 'release/buyer-room/valuation-dossier-index.md', purpose: 'Buyer-room valuation index.' },
    { path: 'release/final-gate-v2-report.json', purpose: 'Final hard polish gate output.' },
    { path: 'release/final-readme.md', purpose: 'Final release README.' },
    { path: 'release/final-limitations.md', purpose: 'Final known limitations.' },
    { path: 'release/final-demo-checklist.md', purpose: 'Final demo checklist.' }
  ];
  return required.map((item) => ({ ...item, status: existsSync(join(rootDir, item.path)) ? 'present' : 'missing' }));
}

function buildPackageSections(rootDir: string): ReleasePackagePlan['packageSections'] {
  const sections = [
    { name: 'Source packages', source: 'packages', destination: 'source/packages' },
    { name: 'Applications', source: 'apps', destination: 'source/apps' },
    { name: 'Scripts', source: 'scripts', destination: 'source/scripts' },
    { name: 'Examples', source: 'examples', destination: 'source/examples' },
    { name: 'Documentation', source: 'docs', destination: 'docs' },
    { name: 'OpenAPI', source: 'openapi', destination: 'docs/openapi' },
    { name: 'Buyer room', source: 'release/buyer-room', destination: 'buyer-room' },
    { name: 'Demo artifacts', source: 'release/demo-artifacts', destination: 'demo-artifacts' },
    { name: 'Security', source: 'release/security', destination: 'security' },
    { name: 'Test results', source: 'release/test-results', destination: 'test-results' },
    { name: 'Screenshots', source: 'release/screenshots', destination: 'screenshots' }
  ];
  return sections.map((section) => ({ ...section, status: existsSync(join(rootDir, section.source)) ? 'included' : 'missing' }));
}

function buildNoLeakageChecks(rootDir: string): ReleaseVerificationReport['checks'] {
  const checks: ReleaseVerificationReport['checks'] = [];
  const privateOverviewPath = join(rootDir, 'docs/private-competitive/overview.md');
  const privateOverview = existsSync(privateOverviewPath) ? readFileSync(privateOverviewPath, 'utf8') : '';
  checks.push({
    id: 'LEAK-PRIVATE-MARKING',
    status: privateOverview.includes('private/data-room only') ? 'pass' : 'blocker',
    message: 'Private competitive overview is marked private/data-room only.',
    evidence: 'docs/private-competitive/overview.md'
  });
  checks.push({
    id: 'CLAIM-OFFICIAL-COMPATIBILITY',
    status: privateOverview.includes('Do not imply certification') || privateOverview.includes('official compatibility') ? 'pass' : 'warning',
    message: 'Official compatibility and certification caveats are present.',
    evidence: 'docs/private-competitive/overview.md'
  });
  return checks;
}

function buildReleaseScriptChecks(rootDir: string): ReleaseVerificationReport['checks'] {
  return ['release-clean.mjs', 'release-package.mjs', 'release-verify.mjs'].map((name) => ({
    id: `SCRIPT-${name.replace(/[^a-z0-9]/gi, '-').toUpperCase()}`,
    status: existsSync(join(rootDir, 'scripts', name)) ? 'pass' as const : 'blocker' as const,
    message: `${name} exists`,
    evidence: `scripts/${name}`
  }));
}

function collectFiles(rootDir: string, ignored: Set<string>): string[] {
  const files: string[] = [];
  const walk = (dir: string): void => {
    if (!existsSync(dir)) return;
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      const rel = relative(rootDir, path).replace(/\\/g, '/');
      if (shouldIgnore(rel, name, ignored)) continue;
      const stat = statSync(path);
      if (stat.isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(rootDir);
  return files.sort();
}

function shouldIgnore(rel: string, name: string, ignored: Set<string>): boolean {
  if (ignored.has(name) || ignored.has(rel)) return true;
  for (const item of ignored) {
    if (rel === item || rel.startsWith(`${item}/`)) return true;
  }
  return false;
}

function toHygieneEntry(rootDir: string, path: string): HygieneFileEntry {
  const body = readFileSync(path);
  const ext = path.includes('.') ? path.slice(path.lastIndexOf('.')).toLowerCase() : '';
  const textLike = TEXT_EXTENSIONS.has(ext);
  const loc = textLike ? body.toString('utf8').split(/\r?\n/).filter((line: string) => line.trim().length > 0).length : 0;
  return { path: relative(rootDir, path).replace(/\\/g, '/'), bytes: body.length, loc, sha256: createHash('sha256').update(body).digest('hex') };
}

function buildDuplicateCandidates(entries: HygieneFileEntry[]): Array<{ sha256: string; paths: string[] }> {
  const byHash = new Map<string, string[]>();
  for (const entry of entries) {
    const paths = byHash.get(entry.sha256) ?? [];
    paths.push(entry.path);
    byHash.set(entry.sha256, paths);
  }
  return Array.from(byHash.entries())
    .filter(([, paths]) => paths.length > 1)
    .map(([sha256, paths]) => ({ sha256, paths }))
    .sort((a, b) => b.paths.length - a.paths.length);
}

function copyPath(from: string, to: string): void {
  if (!existsSync(from)) return;
  const stat = statSync(from);
  if (stat.isDirectory()) {
    mkdirSync(to, { recursive: true });
    for (const name of readdirSync(from)) {
      if (name === 'package-staging' || name === 'source') continue;
      copyPath(join(from, name), join(to, name));
    }
  } else {
    mkdirSync(dirname(to), { recursive: true });
    cpSync(from, to);
  }
}

function writeFile(path: string, body: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
}

function normalizeId(path: string): string {
  return path.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').toUpperCase();
}
