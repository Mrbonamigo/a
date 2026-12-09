import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const { verifyReleaseReadiness } = require('../dist/packages/release-packager/src/index.js');

const report = verifyReleaseReadiness(process.cwd(), { writeReport: true });
console.log(JSON.stringify({ ok: report.readiness.status !== 'blocked', readiness: report.readiness }, null, 2));
if (report.readiness.status === 'blocked') process.exit(1);
