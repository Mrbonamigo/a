import { createRequire } from 'module';
import { mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';

const require = createRequire(import.meta.url);
const { readFileSync } = require('fs');
const { compilePolicySource } = require('../dist/packages/compiler/src/index.js');
const { buildDemoTrilogyPackage, renderDemoTrilogyMarkdown } = require('../dist/packages/demo-trilogy/src/index.js');

const outDir = process.argv.includes('--out-dir') ? process.argv[process.argv.indexOf('--out-dir') + 1] : 'release/demo-artifacts/demo-trilogy';
const sourcePath = process.argv[2]?.endsWith('.aipl') ? process.argv[2] : 'examples/agentic/mcp-tool-governance-v1.aipl';

const source = readFileSync(sourcePath, 'utf8');
const compiled = compilePolicySource(source, { sourceName: sourcePath, stage: 'production' });
if (!compiled.ok) {
  console.error(JSON.stringify(compiled.report, null, 2));
  process.exit(1);
}

const pkg = buildDemoTrilogyPackage(compiled.manifest);
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'demo-trilogy-package.json'), `${JSON.stringify(pkg, null, 2)}\n`);
writeFileSync(join(outDir, 'demo-trilogy.md'), renderDemoTrilogyMarkdown(pkg));
writeFileSync('docs/demo-trilogy.md', renderDemoTrilogyMarkdown(pkg));

for (const persona of pkg.personas) {
  const personaDir = join('demos', persona.id);
  mkdirSync(personaDir, { recursive: true });
  writeFileSync(join(personaDir, 'README.md'), renderDemoTrilogyMarkdown({ ...pkg, personas: [persona], screenshotChecklist: pkg.screenshotChecklist.filter((item) => item.persona === persona.id) }));
}

writeFileSync(join(outDir, 'screenshot-checklist.json'), `${JSON.stringify(pkg.screenshotChecklist, null, 2)}\n`);
console.log(`Wrote premium demo trilogy artifacts to ${outDir}`);
