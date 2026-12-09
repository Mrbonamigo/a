import { rmSync, mkdirSync, writeFileSync } from 'fs';

const targets = [
  'release/package-staging',
  'release/source',
  'release/docs',
  'release/checksums/checksums.json',
  'release/package-result.json',
  'release/final-verification-report.json',
  'release/final-verification-report.md',
  'release/AIPC_RELEASE_PACKAGE.zip'
];
const removed = [];
for (const target of targets) {
  rmSync(target, { recursive: true, force: true });
  removed.push(target);
}
mkdirSync('release', { recursive: true });
writeFileSync('release/release-clean-report.json', `${JSON.stringify({ ok: true, removed, generatedAt: new Date().toISOString() }, null, 2)}\n`);
console.log(JSON.stringify({ ok: true, removed }, null, 2));
