import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const { buildAipcValuationDossier, writeValuationDossierArtifacts } = require('../dist/packages/valuation-dossier/src/index.js');

const dossier = buildAipcValuationDossier('2026-05-31T00:00:00.000Z');
const written = writeValuationDossierArtifacts(process.cwd(), dossier);
console.log(JSON.stringify({ ok: true, written, defensibleRange: dossier.ranges.versionNewDefensible, standardOptionRange: dossier.ranges.standardOptionDiscussion }, null, 2));
