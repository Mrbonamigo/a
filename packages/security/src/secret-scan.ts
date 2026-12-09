import { existsSync, readdirSync, readFileSync, statSync } from 'fs';
import { join } from 'path';

export interface SecretFinding {
  path: string;
  line: number;
  ruleId: string;
  severity: 'warning' | 'blocker';
  excerpt: string;
  remediation: string;
}

export interface SecretScanReport {
  schemaVersion: 'aipc.secret-scan-report.v1';
  generatedAt: string;
  scannedFiles: number;
  blockerCount: number;
  warningCount: number;
  findings: SecretFinding[];
}

const SECRET_RULES = [
  { id: 'PRIVATE_KEY', severity: 'blocker' as const, pattern: /-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/i, remediation: 'Remove private key material from source/release bundle and rotate immediately.' },
  { id: 'OPENAI_STYLE_TOKEN', severity: 'blocker' as const, pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/, remediation: 'Remove provider token and rotate it.' },
  { id: 'AWS_ACCESS_KEY', severity: 'blocker' as const, pattern: /\bAKIA[0-9A-Z]{16}\b/, remediation: 'Remove AWS access key and rotate it.' },
  { id: 'ASSIGNMENT_SECRET', severity: 'warning' as const, pattern: /\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|JWT[_-]?SECRET)[A-Z0-9_]*\s*[:=]\s*['\"]?(?!change-me|placeholder|local-dev-only|dev-secret|example|sample|redacted|\[redacted)([^'\"\s]{12,})/, remediation: 'Move the value to environment/secret manager and commit only a placeholder.' }
];

const DEFAULT_EXCLUDED_DIRS = new Set(['node_modules', 'dist', '.git', '.registry', '.registry_governance_demo', '.aipc-demo-state']);
const DEFAULT_EXTENSIONS = new Set(['.ts', '.js', '.mjs', '.json', '.md', '.yml', '.yaml', '.env', '.example', '.txt', '.aipl']);

export function scanTextForSecrets(path: string, text: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    for (const rule of SECRET_RULES) {
      if (rule.pattern.test(line) && !isAllowedPlaceholder(line)) {
        findings.push({
          path,
          line: index + 1,
          ruleId: rule.id,
          severity: rule.severity,
          excerpt: redactSecretExcerpt(line),
          remediation: rule.remediation
        });
      }
    }
  }
  return findings;
}

export function scanDirectoryForSecrets(rootDir: string, options: { excludedDirs?: string[]; maxFileBytes?: number } = {}): SecretScanReport {
  const excluded = new Set([...(options.excludedDirs ?? []), ...DEFAULT_EXCLUDED_DIRS]);
  const maxFileBytes = options.maxFileBytes ?? 512_000;
  const files: string[] = [];
  walk(rootDir, rootDir, excluded, maxFileBytes, files);
  const findings = files.flatMap((file) => scanTextForSecrets(file, readFileSync(join(rootDir, file), 'utf8')));
  return {
    schemaVersion: 'aipc.secret-scan-report.v1',
    generatedAt: new Date().toISOString(),
    scannedFiles: files.length,
    blockerCount: findings.filter((finding) => finding.severity === 'blocker').length,
    warningCount: findings.filter((finding) => finding.severity === 'warning').length,
    findings
  };
}

function walk(rootDir: string, relativeDir: string, excluded: Set<string>, maxFileBytes: number, files: string[]): void {
  const absoluteDir = relativeDir === rootDir ? rootDir : join(rootDir, relativeDir);
  if (!existsSync(absoluteDir)) return;
  for (const entry of readdirSync(absoluteDir)) {
    if (excluded.has(entry)) continue;
    const absolute = join(absoluteDir, entry);
    const relative = absolute.startsWith(rootDir) ? absolute.slice(rootDir.length).replace(/^[/\\]/, '') : absolute;
    const stats = statSync(absolute);
    if (stats.isDirectory()) {
      walk(rootDir, relative, excluded, maxFileBytes, files);
      continue;
    }
    if (!stats.isFile() || stats.size > maxFileBytes) continue;
    if (shouldScanFile(entry)) files.push(relative);
  }
}

function shouldScanFile(fileName: string): boolean {
  if (fileName.startsWith('.env')) return true;
  const ext = fileName.includes('.') ? fileName.slice(fileName.lastIndexOf('.')) : '';
  return DEFAULT_EXTENSIONS.has(ext);
}

function isAllowedPlaceholder(line: string): boolean {
  return /change-me|change_me|aipc_demo|placeholder|local-dev-only|dev-secret|example|sample|redacted|dummy|YOUR_/i.test(line);
}

function redactSecretExcerpt(line: string): string {
  return line.replace(/([:=]\s*['\"]?)([^'\"\s]{6})([^'\"\s]{4,})([^'\"\s]{3})/g, '$1$2…$4').slice(0, 180);
}
