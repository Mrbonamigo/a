import { createRequire } from 'module';
import { mkdirSync, writeFileSync } from 'fs';
import { spawnSync } from 'child_process';
import { join } from 'path';

const require = createRequire(import.meta.url);
const {
  buildReleasePackagePlan,
  renderReleasePackagePlanMarkdown,
  buildRepositoryHygieneReport,
  renderRepositoryHygieneMarkdown,
  createReleasePackage
} = require('../dist/packages/release-packager/src/index.js');

const root = process.cwd();
const plan = buildReleasePackagePlan(root);
mkdirSync('release', { recursive: true });
writeFileSync('release/release-package-plan.json', `${JSON.stringify(plan, null, 2)}\n`);
writeFileSync('release/release-package-plan.md', renderReleasePackagePlanMarkdown(plan));
const hygiene = buildRepositoryHygieneReport(root);
writeFileSync('release/hygiene-report.json', `${JSON.stringify(hygiene, null, 2)}\n`);
writeFileSync('release/hygiene-report.md', renderRepositoryHygieneMarkdown(hygiene));
if (plan.blockers.length > 0) {
  console.error(JSON.stringify({ ok: false, blockers: plan.blockers }, null, 2));
  process.exit(1);
}
const result = createReleasePackage(root, 'release/package-staging');
let zipStatus = 'not-created';
const zip = spawnSync('zip', ['-qr', 'AIPC_RELEASE_PACKAGE.zip', 'package-staging'], { cwd: join(root, 'release'), stdio: 'ignore' });
if (zip.status === 0) {
  zipStatus = 'created';
}
const finalResult = { ...result, zipPath: zipStatus === 'created' ? 'release/AIPC_RELEASE_PACKAGE.zip' : undefined, zipStatus };
writeFileSync('release/package-result.json', `${JSON.stringify(finalResult, null, 2)}\n`);
console.log(JSON.stringify({ ok: true, stagingDir: result.stagingDir, checksumCount: result.checksumCount, zipStatus }, null, 2));
