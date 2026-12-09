import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { buildProductOnboardingModelV2, writeProductOnboardingArtifacts } from '../dist/packages/guided-onboarding/src/v2.js';

function write(path, body) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body.endsWith('\n') ? body : `${body}\n`, 'utf8');
}

const model = buildProductOnboardingModelV2({
  policyName: 'mcp_tool_governance',
  generatedAt: '2026-05-31T00:00:00.000Z',
  mode: 'buyer-safe'
});
const written = writeProductOnboardingArtifacts(model, 'release/onboarding');
write('docs/onboarding-product-guide.md', written.find((path) => path.endsWith('guided-onboarding-product-guide.md')) ? await import('node:fs/promises').then((fs) => fs.readFile('release/onboarding/guided-onboarding-product-guide.md', 'utf8')) : '');
write('release/screenshots/onboarding/README.md', '# AIPC Guided Onboarding Screenshot Checklist\n\nRequired screenshots:\n- Command Center with persona selector\n- Policy Studio validation callout\n- Agent Graph risk path callout\n- Plan Review delta callout\n- Evidence Room buyer-safe export callout\n- Onboarding completion checklist\n');
console.log(JSON.stringify({ ok: true, status: model.readiness.status, written: written.length }, null, 2));
