import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';

const compose = existsSync('docker/compose.demo.yml') ? 'docker/compose.demo.yml' : 'docker/compose.demo.yml';
const args = ['compose', '-f', compose, 'up', '--build'];
console.log(`AIPC Docker demo command: docker ${args.join(' ')}`);
const result = spawnSync('docker', args, { stdio: 'inherit' });
if (result.error) {
  console.error('Docker command could not be started. Install Docker or run the compose command manually.');
  process.exit(1);
}
process.exit(result.status ?? 0);
