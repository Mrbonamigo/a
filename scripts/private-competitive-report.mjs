import { createRequire } from 'module';
import { mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';

const require = createRequire(import.meta.url);
const { readFileSync } = require('fs');
const { compilePolicySource } = require('../dist/packages/compiler/src/index.js');
const { buildPrivateCompetitiveMatrix, writePrivateCompetitiveArtifacts } = require('../dist/packages/private-competitive/src/index.js');

const sourcePath = process.argv[2]?.endsWith('.aipl') ? process.argv[2] : 'examples/agentic/mcp-tool-governance-v1.aipl';
const source = readFileSync(sourcePath, 'utf8');
const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
if (!compiled.ok) {
  console.error(JSON.stringify(compiled.report, null, 2));
  process.exit(1);
}
const matrix = buildPrivateCompetitiveMatrix({ policyName: compiled.manifest.policyName, policyVersion: compiled.manifest.version });
const written = writePrivateCompetitiveArtifacts(matrix, process.cwd());
mkdirSync('release/buyer-room', { recursive: true });
writeFileSync(join('release/buyer-room', 'private-competitive-artifact-list.json'), `${JSON.stringify({ written }, null, 2)}\n`);
console.log(JSON.stringify({ ok: true, artifactCount: written.length, confidentiality: matrix.confidentiality }, null, 2));
