import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const required = [
  'docker/Dockerfile.api',
  'docker/Dockerfile.web',
  'docker/compose.demo.yml',
  'docker/compose.enterprise.yml',
  'docker/healthcheck-api.sh',
  'docker/healthcheck-web.sh',
  'apps/api/src/db/schema.sql',
  'apps/api/src/db/migrations/001_state_backend_core.sql'
];
const checks = required.map((path) => ({ path, status: existsSync(path) ? 'passed' : 'failed' }));
const schema = readFileSync('apps/api/src/db/schema.sql', 'utf8');
checks.push({ path: 'schema:policies', status: schema.includes('CREATE TABLE IF NOT EXISTS policies') ? 'passed' : 'failed' });
checks.push({ path: 'schema:evidence_bundles', status: schema.includes('CREATE TABLE IF NOT EXISTS evidence_bundles') ? 'passed' : 'failed' });
const report = {
  schemaVersion: 'aipc.docker-smoke-report.v1',
  generatedAt: new Date().toISOString(),
  status: checks.every((check) => check.status === 'passed') ? 'passed' : 'failed',
  checks,
  profiles: ['demo', 'enterprise-review'],
  note: 'This static smoke verifies runtime profile completeness without requiring Docker daemon access in CI-lite environments.'
};
mkdirSync('release', { recursive: true });
writeFileSync(join('release', 'docker-smoke-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
console.log(JSON.stringify(report, null, 2));
process.exit(report.status === 'passed' ? 0 : 1);
