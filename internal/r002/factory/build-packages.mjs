import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const r002Root = path.resolve(here, '..');
const repoRoot = path.resolve(r002Root, '..', '..');
const stagedRoot = path.join(r002Root, 'staged');
const definitions = JSON.parse(fs.readFileSync(path.join(here, 'package-definitions.json'), 'utf8'));
const demoPaths = {
  P02: ['Read the two-page reviewer brief.', 'Choose one of the three attack questions.', 'Walk the 12-minute deterministic demo only if requested.', 'Return the strongest objection, missing negative case, closest existing primitive, and boundary recommendation.'],
  P03: ['Read scope, rights status, and exact included protocol manifest.', 'Implement or run only the included bounded public contract.', 'Execute the included black-box conformance cases without private AIPC functions.', 'Verify the result scope, environment, expiry, signature status, and limitations.'],
  P04: ['Read the Selected Adopter Brief and confirm non-production assumptions.', 'Run the MCP tool-authority positive path.', 'Run every declared negative case, including replay, substitution, bypass, and missing acknowledgement.', 'Inspect proof completeness and stop if any unknown state is relabeled as success.'],
  P05: ['Read the threat boundaries and R001 limitations.', 'Select one trust boundary and map its threat actors, assets, and bypass surface.', 'Run or review the relevant negative/adversarial cases.', 'Verify that missing, stale, self-reported, or out-of-scope evidence cannot close the claim.'],
  P06: ['Read the category map, non-goals, and candidate versioning rules.', 'Select one normative interoperability claim.', 'Confirm the candidate artifact is semantically sufficient for that claim.', 'Use the conformance subset to identify hidden private requirements or unsupported semantics.'],
  P07: ['Read the 20-minute explanation and buyer review guide.', 'Choose one buyer journey and one integration boundary.', 'Follow source -> authority -> decision -> enforcement -> evidence -> claim.', 'Review limitations, deployment assumptions, and the exact evidence needed for a controlled evaluation.']
};

function assertInside(base, target) {
  const relative = path.relative(base, target);
  if (relative.startsWith('..') || path.isAbsolute(relative)) throw new Error(`Path escapes allowed root: ${target}`);
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function copyEntry(source, destination) {
  if (!fs.existsSync(source)) throw new Error(`Missing package source: ${source}`);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  const stat = fs.statSync(source);
  if (stat.isDirectory()) fs.cpSync(source, destination, { recursive: true, force: true });
  else fs.copyFileSync(source, destination);
}

function listFiles(directory) {
  const files = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(directory);
  return files;
}

function write(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content.endsWith('\n') ? content : `${content}\n`);
}

fs.mkdirSync(stagedRoot, { recursive: true });
const packageIndex = [];

for (const definition of definitions.packages) {
  const packageDir = path.join(stagedRoot, `${definition.id}-${definition.slug}`);
  assertInside(stagedRoot, packageDir);
  if (fs.existsSync(packageDir)) fs.rmSync(packageDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(packageDir, 'payload'), { recursive: true });

  for (const item of definition.items) {
    const source = path.resolve(repoRoot, item.from);
    assertInside(repoRoot, source);
    const destination = path.resolve(packageDir, 'payload', item.to);
    assertInside(packageDir, destination);
    copyEntry(source, destination);
  }

  write(path.join(packageDir, 'README_START_HERE.md'), [
    `# ${definition.id} - ${definition.title}`,
    '',
    `**Release state: ${definition.releaseState}. External delivery is not authorized.**`,
    '',
    `Audience: ${definition.audience}`,
    '',
    `Purpose: ${definition.purpose}`,
    '',
    '## Shortest successful evaluation path',
    '',
    '1. Read `SCOPE_AND_CLAIMS.md` and `LIMITATIONS.md`.',
    '2. Confirm `LICENSE_AND_RIGHTS.md` does not block the intended delivery.',
    '3. Review only the files under `payload/` needed for the stated question.',
    '4. Run the path in `DEMO_PATH.md` if present.',
    '5. Verify `CHECKSUMS.sha256` before relying on any artifact.',
    '6. Do not forward, publish, or broaden the claim scope.'
  ].join('\n'));
  write(path.join(packageDir, 'SCOPE_AND_CLAIMS.md'), [
    '# Scope and claims', '', `Purpose: ${definition.purpose}`, '', 'This package permits the recipient to:', '', ...definition.claims.map((claim) => `- ${claim}`), '', 'It does not permit or establish:', '', ...definition.exclusions.map((item) => `- ${item}`)
  ].join('\n'));
  write(path.join(packageDir, 'LIMITATIONS.md'), ['# Limitations', '', ...definition.limitations.map((item) => `- ${item}`), '', '- STAGED means assembled and locally verifiable; it does not mean approved, public, free, open source, certified, or production-ready.', '- External context and package composition do not override the canonical AIPC limitations.'].join('\n'));
  write(path.join(packageDir, 'LICENSE_AND_RIGHTS.md'), ['# License and rights status', '', `Status: **${definition.rightsStatus}**`, '', `Required gate: ${definition.legalIpGate}.`, '', 'No file in this package receives a new license through packaging. Existing declarations and rights remain in force. Resolve artifact ownership, third-party obligations, notices, patent/trade-secret sequencing, trademark, and recipient terms before any delivery.'].join('\n'));
  write(path.join(packageDir, 'REPRODUCIBILITY.md'), ['# Reproducibility', '', 'This directory is generated from `internal/r002/factory/package-definitions.json` by `internal/r002/factory/build-packages.mjs`.', '', 'The builder copies only explicit allowlisted source paths, writes audience-specific controls, runs leakage checks separately, and hashes the staged bytes. Rebuild from the same AIPC workspace and compare `PACKAGE_MANIFEST.json` plus `CHECKSUMS.sha256`. Timestamp differences in the control record do not change payload hashes.'].join('\n'));
  write(path.join(packageDir, 'VERSION_COMPATIBILITY.json'), `${JSON.stringify({ schemaVersion: 'aipc.r002.package-version-compatibility.v1', packageId: definition.id, aipc: 'v2 Reference Edition R001', aipl: '2', governanceIr: 'v2', protocols: 'v2 where included; exact files in PACKAGE_MANIFEST.json', conformance: 'exact included profile/corpus only', generatedFromRevision: 'R002' }, null, 2)}\n`);
  write(path.join(packageDir, 'OWNER_RELEASE_STATUS.json'), `${JSON.stringify({ schemaVersion: 'aipc.r002.owner-release-status.v1', packageId: definition.id, status: definition.releaseState, ownerGate: definition.ownerGate, allowedDeliveryMode: definition.allowedDeliveryMode, expiryRule: definition.expiryRule, publicationAuthorized: false, externalTransmissionAuthorized: false }, null, 2)}\n`);
  write(path.join(packageDir, 'SIGNATURE_STATUS.json'), `${JSON.stringify({ schemaVersion: 'aipc.r002.signature-status.v1', packageId: definition.id, status: 'NOT_SIGNED', reason: 'R002 staging signature authority is intentionally unset pending owner decision OD-15.', externalReleaseBlocked: true }, null, 2)}\n`);
  if (demoPaths[definition.id]) {
    write(path.join(packageDir, 'DEMO_PATH.md'), [`# ${definition.id} deterministic evaluation path`, '', ...demoPaths[definition.id].map((step, index) => `${index + 1}. ${step}`), '', 'Pass only when the recipient can answer the package question without founder narration and without extending any claim beyond the included evidence.'].join('\n'));
  }

  const hashable = listFiles(packageDir).filter((file) => !['PACKAGE_MANIFEST.json', 'CHECKSUMS.sha256', 'PRIVATE_EXCLUSION_CHECK.json'].includes(path.basename(file)));
  const entries = hashable.map((file) => ({ path: path.relative(packageDir, file).split(path.sep).join('/'), bytes: fs.statSync(file).size, sha256: sha256(file) }));
  const manifest = { schemaVersion: 'aipc.r002.package-manifest.v1', packageId: definition.id, title: definition.title, audience: definition.audience, purpose: definition.purpose, releaseState: definition.releaseState, entries, fileCount: entries.length, payloadBytes: entries.reduce((sum, entry) => sum + entry.bytes, 0) };
  write(path.join(packageDir, 'PACKAGE_MANIFEST.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  write(path.join(packageDir, 'CHECKSUMS.sha256'), entries.map((entry) => `${entry.sha256} *${entry.path}`).join('\n'));
  packageIndex.push({ id: definition.id, directory: path.relative(r002Root, packageDir).split(path.sep).join('/'), title: definition.title, releaseState: definition.releaseState, fileCount: entries.length, payloadBytes: manifest.payloadBytes });
}

write(path.join(stagedRoot, 'STAGING_INDEX.json'), `${JSON.stringify({ schemaVersion: 'aipc.r002.staging-index.v1', packages: packageIndex }, null, 2)}\n`);
console.log(JSON.stringify({ packagesBuilt: packageIndex.length, packages: packageIndex }));
