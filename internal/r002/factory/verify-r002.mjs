import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const repoRoot = path.resolve(root, '..', '..');
const evidenceDir = path.join(root, 'evidence');
fs.mkdirSync(evidenceDir, { recursive: true });

const checks = [];
function record(id, passed, details) { checks.push({ id, result: passed ? 'PASS' : 'FAIL', details }); }
function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
function listFiles(directory, accepted) {
  const result = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (!accepted || accepted(full)) result.push(full);
    }
  };
  walk(directory);
  return result;
}

const required = [
  'D01_FOUNDER_STUDY_EDITION.md', 'D02_FOUNDER_QUESTION_BANK.json', 'D03_ECOSYSTEM_AND_CATEGORY_MAP.md',
  'D04_EXTERNALIZATION_PACK/README.md', 'D05_DISTRIBUTION_BOUNDARY_DOSSIER.md', 'D06_IP_AND_LICENSE_DECISION_SUPPORT.md',
  'D07_COMMERCIAL_MOAT_REGISTER.md', 'D08_FOUNDING_REVIEWER_DISCOVERY.json', 'D09_GAP_PROPOSAL_PACK.md',
  'D10_OWNER_DECISION_REGISTER.md', 'D11_CONSUMER_PACKAGE_FACTORY.md', 'D12_PACKAGE_RELEASE_MATRIX.md',
  'D13_PACKAGE_LEAKAGE_AUDIT.md', 'D14_PACKAGE_DEMO_PATHS.md'
];
const missing = required.filter((relative) => !fs.existsSync(path.join(root, 'deliverables', relative)));
record('deliverables-d01-d14', missing.length === 0, missing.length ? `Missing: ${missing.join(', ')}` : 'All D01-D14 primary artifacts exist.');

const control = readJson(path.join(root, 'CONTROL.json'));
const qualityRules = control.contentQualityRules ?? {};
record('content-quality-policy', qualityRules.templateGeneratedProse === false && qualityRules.repetitionForVolume === false && qualityRules.filler === false && qualityRules.pageWordParagraphOrByteQuotas === false, 'No templated prose, repetition for volume, filler, or content-size quotas are authorized.');

const bank = readJson(path.join(root, 'deliverables', 'D02_FOUNDER_QUESTION_BANK.json'));
const uniqueQuestions = new Set(bank.questions.map((question) => question.id));
const normalizedPrompts = bank.questions.map((question) => question.prompt.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim());
const normalizedAnswers = bank.questions.map((question) => question.canonicalAnswer.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim());
const uniquePrompts = new Set(normalizedPrompts);
const uniqueAnswers = new Set(normalizedAnswers);
const unsupported = bank.questions.filter((question) => !question.canonicalAnswer || !question.sourceAnchors?.length || question.status !== 'grounded');
record('question-bank-count', bank.questionCount >= 100 && bank.questions.length === bank.questionCount && uniqueQuestions.size === bank.questionCount, `${bank.questionCount} questions; ${uniqueQuestions.size} unique IDs.`);
record('question-bank-originality', uniquePrompts.size === bank.questionCount && uniqueAnswers.size === bank.questionCount && bank.method.includes('No generated prompt template'), `${uniquePrompts.size} unique prompts; ${uniqueAnswers.size} unique answers; individually authored method declared.`);
record('question-bank-grounding', unsupported.length === 0, unsupported.length ? `${unsupported.length} unsupported or unanchored questions.` : 'Every question has a canonical answer, source anchors, and grounded status.');

const deliverableMarkdown = listFiles(path.join(root, 'deliverables'), (file) => file.endsWith('.md'));
const paragraphLocations = new Map();
for (const file of deliverableMarkdown) {
  const paragraphs = fs.readFileSync(file, 'utf8').split(/\r?\n\s*\r?\n/);
  for (const paragraph of paragraphs) {
    const normalized = paragraph.replace(/\s+/g, ' ').trim();
    if (normalized.length < 80 || normalized.startsWith('|') || normalized.startsWith('#') || normalized.startsWith('- `')) continue;
    const key = normalized.toLowerCase();
    const locations = paragraphLocations.get(key) ?? [];
    locations.push(path.relative(root, file).split(path.sep).join('/'));
    paragraphLocations.set(key, locations);
  }
}
const repeatedParagraphs = [...paragraphLocations.entries()].filter(([, locations]) => locations.length > 1);
record('deliverable-repetition-audit', repeatedParagraphs.length === 0, repeatedParagraphs.length ? repeatedParagraphs.slice(0, 20) : `${deliverableMarkdown.length} deliverable files scanned; no repeated substantive paragraphs.`);

const localAnchorFailures = [];
for (const question of bank.questions) {
  for (const anchor of question.sourceAnchors) {
    const rawPath = anchor.split('#')[0];
    const resolved = /^[A-Za-z]:\\/.test(rawPath) ? rawPath : path.resolve(repoRoot, rawPath);
    if (!fs.existsSync(resolved)) localAnchorFailures.push({ question: question.id, anchor });
  }
}
record('canonical-anchor-existence', localAnchorFailures.length === 0, localAnchorFailures.length ? localAnchorFailures.slice(0, 20) : 'All question-bank local source anchors resolve.');

const reviewer = readJson(path.join(root, 'deliverables', 'D08_FOUNDING_REVIEWER_DISCOVERY.json'));
record('reviewer-discovery-range', reviewer.researchListCount >= 50 && reviewer.researchListCount <= 100 && reviewer.shortlistCount >= 15 && reviewer.shortlistCount <= 20, `${reviewer.researchListCount} research candidates and ${reviewer.shortlistCount} shortlisted.`);
record('reviewer-no-outreach', [...reviewer.researchList, ...reviewer.shortlist].every((candidate) => candidate.contactAuthorized === false), 'Every candidate is explicitly marked contactAuthorized=false.');

const definition = readJson(path.join(root, 'factory', 'package-definitions.json'));
record('package-definition-count', definition.packages.length === 8 && definition.packages.every((item) => item.releaseState === 'STAGED'), `${definition.packages.length} package definitions; all remain STAGED.`);

const stagingIndex = readJson(path.join(root, 'staged', 'STAGING_INDEX.json'));
record('staged-package-count', stagingIndex.packages.length === 8, `${stagingIndex.packages.length} staged packages.`);
const leakage = readJson(path.join(evidenceDir, 'PACKAGE_LEAKAGE_AUDIT.json'));
record('package-leakage-audit', leakage.packageCount === 8 && leakage.blockedCount === 0, `${leakage.passCount} passed; ${leakage.blockedCount} blocked.`);

const signatureStates = stagingIndex.packages.map((item) => readJson(path.join(root, item.directory, 'SIGNATURE_STATUS.json')));
record('signature-release-block', signatureStates.every((state) => state.status === 'NOT_SIGNED' && state.externalReleaseBlocked === true), 'All packages explicitly block external release until OD-15.');

const authoredRoots = ['README.md', 'CONTROL.json', 'content', 'deliverables', 'lab', 'factory', 'sources'];
const authoredFiles = authoredRoots.flatMap((entry) => {
  const target = path.join(root, entry);
  if (!fs.existsSync(target)) return [];
  return fs.statSync(target).isDirectory() ? listFiles(target, (file) => /\.(md|json|js|mjs|html|css|cmd)$/i.test(file)) : [target];
}).filter((file) => !file.endsWith('verify-r002.mjs'));
const portuguesePattern = /\b(n\u00e3o|nunca|para|porque|trabalho|entrega|pergunta|resposta|p\u00fablico|privado|evid\u00eancia|autoridade|governan\u00e7a|decis\u00e3o|aplica\u00e7\u00e3o|prova|c\u00f3digo|licen\u00e7a|revis\u00e3o)\b/giu;
const languageFindings = [];
for (const file of authoredFiles) {
  const text = fs.readFileSync(file, 'utf8');
  const matches = [...text.matchAll(portuguesePattern)].map((match) => match[0]);
  if (matches.length) languageFindings.push({ file: path.relative(root, file).split(path.sep).join('/'), matches: [...new Set(matches)] });
}
record('english-only-authored-material', languageFindings.length === 0, languageFindings.length ? languageFindings : `${authoredFiles.length} authored files scanned; no Portuguese prose markers found.`);

const labHtml = fs.readFileSync(path.join(root, 'lab', 'index.html'), 'utf8');
const labJs = fs.readFileSync(path.join(root, 'lab', 'app.js'), 'utf8');
record('lab-static-contract', ['study-view', 'rehearse-view', 'explain-view', 'founder-answer', 'answer-panel'].every((id) => labHtml.includes(`id="${id}"`)) && labJs.includes('localStorage') && labJs.includes('revealAnswer'), 'Study, rehearsal, explanation, answer-first, local progress, and reveal contracts are present.');

async function smokeLab() {
  const child = spawn(process.execPath, [path.join(root, 'lab', 'server.mjs')], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, AIPC_R002_PORT: '4181' } });
  const started = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Lab server start timeout')), 8000);
    child.stdout.on('data', (data) => { if (data.toString().includes('http://127.0.0.1:4181')) { clearTimeout(timeout); resolve(); } });
    child.on('exit', (code) => reject(new Error(`Lab server exited early: ${code}`)));
  });
  try {
    await started;
    const routes = ['/', '/app.js', '/styles.css', '/concepts.json', '/questions.json'];
    const results = [];
    for (const route of routes) {
      const response = await fetch(`http://127.0.0.1:4181${route}`);
      const body = await response.text();
      results.push({ route, status: response.status, bytes: Buffer.byteLength(body) });
    }
    return results;
  } finally {
    child.kill();
  }
}

try {
  const labSmoke = await smokeLab();
  record('lab-http-smoke', labSmoke.every((item) => item.status === 200), labSmoke);
} catch (error) {
  record('lab-http-smoke', false, error.message);
}

const failed = checks.filter((check) => check.result === 'FAIL');
const report = { schemaVersion: 'aipc.r002.verification-report.v1', status: failed.length ? 'FAILED' : 'GREEN', checksPassed: checks.length - failed.length, checksFailed: failed.length, checks };
fs.writeFileSync(path.join(evidenceDir, 'R002_VERIFICATION_REPORT.json'), `${JSON.stringify(report, null, 2)}\n`);
const markdown = ['# R002 Verification Report', '', `Status: **${report.status}**`, '', `Passed: ${report.checksPassed}. Failed: ${report.checksFailed}.`, '', '| Check | Result | Details |', '|---|---|---|', ...checks.map((check) => `| ${check.id} | ${check.result} | ${typeof check.details === 'string' ? check.details.replaceAll('|', '\\|').replaceAll('\n', ' ') : JSON.stringify(check.details).replaceAll('|', '\\|')} |`)].join('\n');
fs.writeFileSync(path.join(evidenceDir, 'R002_VERIFICATION_REPORT.md'), `${markdown}\n`);
console.log(JSON.stringify(report));
if (failed.length) process.exitCode = 1;
