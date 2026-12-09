import { spawnSync } from 'node:child_process';
const args = ['compose', '-f', 'docker/compose.enterprise.yml', 'up', '--build'];
console.log(`AIPC Docker enterprise-review command: docker ${args.join(' ')}`);
const result = spawnSync('docker', args, { stdio: 'inherit' });
if (result.error) {
  console.error('Docker command could not be started. Install Docker or run the compose command manually.');
  process.exit(1);
}
process.exit(result.status ?? 0);
