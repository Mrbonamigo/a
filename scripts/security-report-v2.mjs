import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { loadAipcConfigFromEnv } from '../dist/packages/config/src/index.js';
import { buildSecurityHardeningReport, buildSecurityHardeningReportV2, renderSecurityPostureSummaryV2, scanDirectoryForSecrets, writeDependencyInventory } from '../dist/packages/security/src/index.js';
import { existsSync, readFileSync, rmSync } from 'node:fs';

function write(path, body) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
}

const source = readFileSync('examples/agentic/mcp-tool-governance-v1.aipl', 'utf8');
const compiled = compilePolicySource(source, { sourceName: 'examples/agentic/mcp-tool-governance-v1.aipl', stage: 'production' });
if (!compiled.ok) throw new Error('Cannot generate security report because demo policy does not compile.');

const config = loadAipcConfigFromEnv({
  AIPC_ENV: 'production',
  AIPC_AUTH_MODE: 'signed-session',
  AIPC_ENCRYPTION_KEY: 'enterprise-demo-secret-material-32-bytes-minimum',
  AIPC_JWT_SECRET: 'enterprise-demo-secret-material-32-bytes-minimum-jwt',
  AIPC_FAIL_MODE: 'closed',
  AIPC_WORM_MODE: 'true',
  AIPC_CORS_ORIGINS: 'https://buyer-room.example',
  AIPC_RATE_LIMIT_MAX_REQUESTS: '120'
});
const baseReport = buildSecurityHardeningReport({ config, manifest: compiled.manifest, graph: compiled.graph });
for (const stale of ['docs/security/security-hardening-report-v2.json', 'release/security/security-hardening-report-v2.json', 'release/security/secret-scan-report.json']) {
  if (existsSync(stale)) rmSync(stale, { force: true });
}
const secretScan = scanDirectoryForSecrets(process.cwd(), { excludedDirs: ['node_modules', 'dist', 'release', 'tests', 'scripts'] });
const dependencyInventory = writeDependencyInventory('release/security/sbom-or-dependency-inventory.json', process.cwd());
const report = buildSecurityHardeningReportV2({ config, baseReport, secretScan, dependencyInventory, generatedAt: '2026-05-31T00:00:00.000Z' });

write('docs/security/security-hardening-report-v2.json', JSON.stringify(report, null, 2));
write('docs/security/threat-model-v2.md', `# AIPC Threat Model v2\n\nSecurity posture score: **${report.readiness.score}/100**.\n\n## Hardening focus\n- Fail-closed runtime decisions by default.\n- AES-256-GCM local encryption primitive with buyer KMS adapter contract.\n- Signed session helper and OIDC adapter contract.\n- Secret scanning, dependency inventory, RBAC and redaction tests.\n\n## Key threats\n- PDP unavailable during runtime decision: denied by fail-closed default.\n- Buyer packet leaking raw prompts or tokens: redaction keys and buyer mode tests cover sensitive fields.\n- Tampered evidence artifact: checksum and artifact integrity tests detect changes.\n- Unauthorized mutation by buyer/auditor role: API RBAC negative tests enforce denial.\n\n## Boundary\n${report.disclaimer}\n`);
write('docs/security/redaction-and-privacy.md', `# AIPC Redaction and Privacy v2\n\nBuyer Viewer, Auditor, CISO and Legal/Compliance roles receive buyer-safe redaction by default. Sensitive keys matching source, raw, secret, token, password, private, prompt or payload are replaced before buyer-visible export.\n\nEvery evidence export should declare persona, redaction profile, checksum and missing-evidence count.\n`);
write('release/security/security-posture-summary.md', renderSecurityPostureSummaryV2(report));
write('release/security/security-hardening-report-v2.json', JSON.stringify(report, null, 2));
write('release/security/secret-scan-report.json', JSON.stringify(secretScan, null, 2));
console.log(JSON.stringify({ ok: true, score: report.readiness.score, blockers: report.readiness.blockerCount, warnings: report.readiness.warningCount }, null, 2));
