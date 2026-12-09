import { buildAipcManualSuite, writeManualSuiteArtifacts } from '../dist/packages/manuals/src/index.js';

const suite = buildAipcManualSuite({ policyName: 'mcp_tool_governance', generatedAt: '2026-05-31T00:00:00.000Z' });
const written = writeManualSuiteArtifacts(suite, '.');
console.log(JSON.stringify({ ok: true, documents: suite.documents.length, written: written.length }, null, 2));
