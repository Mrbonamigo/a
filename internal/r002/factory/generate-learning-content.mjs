import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { authoredQuestions } from '../content/authored-questions.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const concepts = JSON.parse(fs.readFileSync(path.join(root, 'content', 'concepts.json'), 'utf8'));
const deliverables = path.join(root, 'deliverables');
fs.mkdirSync(deliverables, { recursive: true });

const modules = [...concepts.modules].sort((a, b) => a.order - b.order);
const moduleById = new Map(modules.map((module) => [module.id, module]));
const sequenceByModule = new Map();

const questions = authoredQuestions.map((question, index) => {
  const module = moduleById.get(question.moduleId);
  if (!module) throw new Error(`Unknown module in authored question: ${question.moduleId}`);
  const sequenceInModule = (sequenceByModule.get(question.moduleId) ?? 0) + 1;
  sequenceByModule.set(question.moduleId, sequenceInModule);
  return {
    id: `Q${String(index + 1).padStart(3, '0')}`,
    moduleId: question.moduleId,
    moduleTitle: module.title,
    moduleOrder: module.order,
    sequenceInModule,
    level: question.level,
    prompt: question.prompt,
    canonicalAnswer: question.canonicalAnswer,
    sourceAnchors: module.sourceAnchors,
    status: 'grounded',
    answerFirst: true
  };
});

const bank = {
  schemaVersion: 'aipc.r002.founder-question-bank.v1',
  language: 'en-US',
  questionCount: questions.length,
  unresolvedCount: 0,
  method: 'Individually authored scenario, architecture, runtime, security, standards, and hostile-reviewer questions. No generated prompt template is used.',
  questions
};
fs.writeFileSync(path.join(deliverables, 'D02_FOUNDER_QUESTION_BANK.json'), `${JSON.stringify(bank, null, 2)}\n`);

const bankIndex = [
  '# D02 - Founder Question Bank',
  '',
  `Status: private, English-only, source-anchored. Total questions: **${questions.length}**.`,
  '',
  'Every prompt and canonical answer was written individually. The local Founder Comprehension Lab provides answer-first rehearsal; the JSON file is the canonical machine-readable bank.',
  '',
  '| Module | Questions |',
  '|---|---:|',
  ...modules.map((module) => `| ${module.title} | ${questions.filter((question) => question.moduleId === module.id).length} |`),
  '',
  '## Unresolved register',
  '',
  'No unsupported answer is present in the answer key. A future question that requires owner intent, external validation, a legal conclusion, or unimplemented behavior must be marked `unresolved`; its answer must not be invented.'
].join('\n');
fs.writeFileSync(path.join(deliverables, 'D02_FOUNDER_QUESTION_BANK.md'), `${bankIndex}\n`);

const study = [
  '# D01 - Founder Study Edition',
  '',
  'Status: private. Purpose: enable the founder to direct, judge, and explain AIPC without reading source code or memorizing implementation details.',
  '',
  'Use this as a working session: read the frame, resolve the scenario, answer the founder check before revealing it, then inspect the canonical anchors only where the reasoning breaks.',
  '',
  '## Stable explanation ladder',
  '',
  '- **30 seconds:** AIPC controls what autonomous systems may do, governs how that authority changes, and preserves verifiable proof of consequential decisions.',
  '- **5 minutes:** Explain AUTHOR -> GOVERN -> PROVE, one identity-to-authority example, and why decision proof differs from enforcement proof.',
  '- **20 minutes:** Add the AIPL semantic pipeline, authority hierarchy, change lifecycle, evidence requirements, conformance boundary, self-governance, ecosystem integrations, commercial boundary, and current limitations.',
  '',
  ...modules.flatMap((module) => [
    `## ${module.order}. ${module.title}`,
    '',
    module.definition,
    '',
    `**Operational reason:** ${module.why}`,
    '',
    `**Case:** ${module.example}`,
    '',
    `**Boundary:** ${module.not}`,
    '',
    `**System location:** ${module.where}`,
    '',
    `**Failure to diagnose:** ${module.failure}`,
    '',
    `**Adversarial pressure:** ${module.adversarial}`,
    '',
    `**Founder check - answer before revealing:** ${module.founderCheck}`,
    '',
    '<details><summary>Canonical answer</summary>',
    '',
    module.canonicalAnswer,
    '',
    '</details>',
    '',
    `**Canonical anchors:** ${module.sourceAnchors.map((anchor) => `\`${anchor}\``).join('; ')}`,
    ''
  ]),
  '## Completion test',
  '',
  `Completion means preserving one category across the 30-second, 5-minute, and 20-minute explanations; separating identity, authority, decision, enforcement, evidence, and conformance; stating current limitations without weakening the thesis; and answering at least 80% of the ${questions.length}-question bank before revealing the answer.`
].join('\n');
fs.writeFileSync(path.join(deliverables, 'D01_FOUNDER_STUDY_EDITION.md'), `${study}\n`);

console.log(JSON.stringify({ modules: modules.length, questions: questions.length, outputs: ['D01_FOUNDER_STUDY_EDITION.md', 'D02_FOUNDER_QUESTION_BANK.json', 'D02_FOUNDER_QUESTION_BANK.md'] }));
