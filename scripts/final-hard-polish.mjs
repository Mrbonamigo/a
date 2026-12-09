import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const { runFinalHardPolish } = require('../dist/packages/final-gate-v2/src/index.js');

const result = runFinalHardPolish(process.cwd(), '2026-05-31T00:00:00.000Z');
console.log(JSON.stringify({ ok: result.report.status !== 'blocked', status: result.report.status, blockers: result.report.blockerCount, warnings: result.report.warningCount, score: result.report.scorecard.weightedScore, written: result.written.length }, null, 2));
if (result.report.status === 'blocked') process.exit(1);
