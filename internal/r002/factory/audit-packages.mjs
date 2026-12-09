import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const staged = path.join(root, 'staged');
const evidence = path.join(root, 'evidence');
fs.mkdirSync(evidence, { recursive: true });

const globallyForbiddenNames = [/\.env$/i, /id_rsa/i, /id_ed25519/i, /private[-_]?key/i, /credentials?/i, /recovery[-_]?secret/i];
const forbiddenText = [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, /\b(?:api[_-]?key|client[_-]?secret|password)\s*[:=]\s*[^\s<]{8,}/i];
const privateMarkers = ['docs/valuation/', 'docs/private-competitive/', 'valuation-dossier'];

function sha256(file) { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
function listFiles(directory) {
  const result = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full); else result.push(full);
    }
  };
  walk(directory);
  return result;
}

const reports = [];
for (const directoryName of fs.readdirSync(staged).filter((name) => /^P\d\d-/.test(name)).sort()) {
  const packageDir = path.join(staged, directoryName);
  const packageId = directoryName.slice(0, 3);
  const files = listFiles(packageDir);
  const findings = [];
  for (const file of files) {
    const relative = path.relative(packageDir, file).split(path.sep).join('/');
    if (globallyForbiddenNames.some((pattern) => pattern.test(path.basename(file)))) findings.push({ severity: 'block', file: relative, rule: 'forbidden-secret-like-filename' });
    const bytes = fs.readFileSync(file);
    if (bytes.length <= 2_000_000 && !/\.(zip|exe|dll|png|jpg|jpeg|pdf)$/i.test(file)) {
      const text = bytes.toString('utf8');
      for (const pattern of forbiddenText) if (pattern.test(text)) findings.push({ severity: 'block', file: relative, rule: 'credential-or-private-key-pattern' });
      if (packageId !== 'P08' && privateMarkers.some((marker) => text.toLowerCase().includes(marker.toLowerCase()))) findings.push({ severity: 'block', file: relative, rule: 'private-diligence-path-marker' });
      if (!['P07', 'P08'].includes(packageId) && text.toLowerCase().includes('buyer-room/')) findings.push({ severity: 'block', file: relative, rule: 'buyer-only-path-marker' });
    }
  }
  if (packageId !== 'P08' && files.some((file) => /(^|[\\/])valuation(?:[\\/]|[_-](?:dossier|model|analysis|scenario|report))|private-competitive/i.test(path.relative(packageDir, file)))) findings.push({ severity: 'block', file: '.', rule: 'private-diligence-filename' });
  const required = ['PACKAGE_MANIFEST.json', 'SCOPE_AND_CLAIMS.md', 'LIMITATIONS.md', 'LICENSE_AND_RIGHTS.md', 'README_START_HERE.md', 'CHECKSUMS.sha256', 'REPRODUCIBILITY.md', 'VERSION_COMPATIBILITY.json', 'OWNER_RELEASE_STATUS.json', 'SIGNATURE_STATUS.json'];
  for (const name of required) if (!fs.existsSync(path.join(packageDir, name))) findings.push({ severity: 'block', file: name, rule: 'missing-required-control' });
  const checksumLines = fs.existsSync(path.join(packageDir, 'CHECKSUMS.sha256')) ? fs.readFileSync(path.join(packageDir, 'CHECKSUMS.sha256'), 'utf8').trim().split(/\r?\n/).filter(Boolean) : [];
  for (const line of checksumLines) {
    const match = /^([a-f0-9]{64}) \*(.+)$/.exec(line);
    if (!match) { findings.push({ severity: 'block', file: 'CHECKSUMS.sha256', rule: 'invalid-checksum-line' }); continue; }
    const target = path.resolve(packageDir, match[2]);
    if (!target.startsWith(`${packageDir}${path.sep}`) || !fs.existsSync(target) || sha256(target) !== match[1]) findings.push({ severity: 'block', file: match[2], rule: 'checksum-mismatch-or-missing' });
  }
  const report = { schemaVersion: 'aipc.r002.private-exclusion-check.v1', packageId, result: findings.length ? 'BLOCKED' : 'PASS', filesScanned: files.length, findings };
  fs.writeFileSync(path.join(packageDir, 'PRIVATE_EXCLUSION_CHECK.json'), `${JSON.stringify(report, null, 2)}\n`);
  reports.push(report);
}

const summary = { schemaVersion: 'aipc.r002.package-leakage-audit.v1', packageCount: reports.length, passCount: reports.filter((report) => report.result === 'PASS').length, blockedCount: reports.filter((report) => report.result === 'BLOCKED').length, reports };
fs.writeFileSync(path.join(evidence, 'PACKAGE_LEAKAGE_AUDIT.json'), `${JSON.stringify(summary, null, 2)}\n`);
console.log(JSON.stringify(summary));
if (summary.blockedCount) process.exitCode = 1;
