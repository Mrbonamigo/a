import { rmSync } from 'node:fs';
for (const path of ['.aipc-demo-state', 'storage/demo-artifacts', 'release/docker-smoke-report.json']) {
  rmSync(path, { recursive: true, force: true });
  console.log(`removed ${path}`);
}
