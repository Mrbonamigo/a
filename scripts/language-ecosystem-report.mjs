import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { buildAiplLanguageEcosystemReport } from '../dist/packages/aipl-language-service/src/index.js';
const report = buildAiplLanguageEcosystemReport();
mkdirSync('release/language', { recursive: true });
writeFileSync('release/language/aipl-language-ecosystem-report.json', `${JSON.stringify(report, null, 2)}\n`, 'utf8');
writeFileSync('release/language/aipl-language-ecosystem-report.md', `# AIPL Language Ecosystem Report\n\nComponents: ${report.components.length}\n\n${report.components.map((c) => `- **${c.id}** (${c.status}) — ${c.path}: ${c.buyerValue}`).join('\n')}\n`, 'utf8');
console.log(JSON.stringify({ ok: true, components: report.components.length }, null, 2));
