import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const outputDir = path.join(root, 'deliverables');

const tracks = [
  {
    repo: 'modelcontextprotocol/modelcontextprotocol',
    lens: 'MCP protocol and tool-security boundary',
    thesis: 'Attack whether AIPC can bind principal, purpose, tool schema, payload, decision, acknowledgement, and proof across MCP without duplicating MCP authorization.'
  },
  {
    repo: 'a2aproject/A2A',
    lens: 'agent-to-agent interoperability',
    thesis: 'Attack whether AIPC Charters and non-amplifying delegation add a necessary authority layer around A2A tasks or merely duplicate protocol security.'
  },
  {
    repo: 'open-policy-agent/opa',
    lens: 'general policy decision and Rego semantics',
    thesis: 'Attack the claim that AIPC should complement or lower to OPA rather than collapse into a conventional policy engine.'
  },
  {
    repo: 'cedar-policy/cedar',
    lens: 'typed authorization and formal analysis',
    thesis: 'Attack the semantic boundary between Cedar principal-action-resource-context authorization and AIPC institutional authority, lifecycle, and proof.'
  },
  {
    repo: 'openfga/openfga',
    lens: 'relationship-based and fine-grained authorization',
    thesis: 'Attack whether AIPC authority graphs need distinct Charter, purpose, budget, delegation, and evidence semantics beyond relationship tuples.'
  },
  {
    repo: 'spiffe/spiffe',
    lens: 'workload identity and trust domains',
    thesis: 'Attack the exact boundary where SPIFFE workload identity should stop and AIPC purpose-bound effective authority should begin.'
  },
  {
    repo: 'open-telemetry/opentelemetry-specification',
    lens: 'telemetry, context, and schema evolution',
    thesis: 'Attack AIPC’s separation between telemetry and evidence: identify when OTel data can satisfy a claim and when independent evidence semantics are still required.'
  },
  {
    repo: 'ocsf/ocsf-schema',
    lens: 'security-event normalization and AI-operation telemetry',
    thesis: 'Attack whether AIPC evidence envelopes add necessary scope, freshness, independence, and claim semantics beyond OCSF-normalized events.'
  },
  {
    repo: 'openid/authzen',
    lens: 'PDP-to-PEP authorization interoperability',
    thesis: 'Attack whether an AuthZEN edge can carry a bounded AIPC decision without losing obligations, hashes, expiry, acknowledgement, and proof expectations.'
  },
  {
    repo: 'OWASP/www-project-top-10-for-large-language-model-applications',
    lens: 'agentic and generative-AI security',
    thesis: 'Attack AIPC against goal hijack, tool misuse, identity abuse, supply chain compromise, memory/context poisoning, bypass, and rogue-agent cases.'
  }
];

function getJson(url) {
  return new Promise((resolve, reject) => {
    const request = https.get(url, { headers: { 'User-Agent': 'AIPC-R002-Private-Research', Accept: 'application/vnd.github+json' } }, (response) => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', (chunk) => { body += chunk; });
      response.on('end', () => {
        if (response.statusCode < 200 || response.statusCode >= 300) {
          reject(new Error(`GitHub API ${response.statusCode}: ${url}`));
          return;
        }
        resolve(JSON.parse(body));
      });
    });
    request.on('error', reject);
  });
}

const candidates = [];
for (const track of tracks) {
  const contributors = await getJson(`https://api.github.com/repos/${track.repo}/contributors?per_page=12&anon=0`);
  for (const contributor of contributors) {
    if (contributor.type !== 'User' || /\[bot\]$|bot$|dependabot|renovate/i.test(contributor.login)) continue;
    candidates.push({
      id: `github:${contributor.login}`,
      publicHandle: contributor.login,
      publicProfile: contributor.html_url,
      publicEvidence: `https://github.com/${track.repo}/commits?author=${encodeURIComponent(contributor.login)}`,
      project: track.repo,
      publicContributionCountObserved: contributor.contributions,
      lens: track.lens,
      whyRelevant: `Public contributor to ${track.repo}; relevant to ${track.lens}. Contribution count is a discovery signal only, not proof of current role, availability, or endorsement.`,
      thesisToAttack: track.thesis,
      contactAuthorized: false
    });
  }
}

const deduped = [];
const seen = new Set();
for (const candidate of candidates) {
  const key = `${candidate.publicHandle}:${candidate.project}`;
  if (seen.has(key)) continue;
  seen.add(key);
  deduped.push(candidate);
}

const researchList = deduped.slice(0, 100);
const shortlist = [];
for (const track of tracks) {
  shortlist.push(...researchList.filter((candidate) => candidate.project === track.repo).slice(0, 2));
}

const payload = {
  schemaVersion: 'aipc.r002.founding-reviewer-discovery.v1',
  generatedAt: new Date().toISOString(),
  researchMethod: 'Public GitHub contributor discovery from ten official adjacent standard/project repositories. No contact details were collected beyond public profile links. Human owner review is required before any outreach.',
  constraints: [
    'No outreach is authorized.',
    'Repository contribution is a relevance signal, not proof of employment, current maintainer status, identity, availability, independence, or endorsement.',
    'The shortlist balances technical perspectives rather than employer prestige.',
    'Before approved outreach, manually verify current public role, conflict, contact preference, and the minimum safe disclosure.'
  ],
  researchListCount: researchList.length,
  shortlistCount: shortlist.length,
  researchList,
  shortlist
};
fs.writeFileSync(path.join(outputDir, 'D08_FOUNDING_REVIEWER_DISCOVERY.json'), `${JSON.stringify(payload, null, 2)}\n`);

const markdown = [
  '# D08 - Founding Reviewer Discovery Pack',
  '',
  `Generated from public project evidence. Research list: **${researchList.length}** candidates. Balanced shortlist: **${shortlist.length}** candidates.`,
  '',
  '**No outreach is authorized.** A public contribution does not prove current employment, identity, independence, availability, or endorsement. Verify each candidate manually before any owner-approved contact.',
  '',
  '## Shortlist',
  '',
  '| Public handle | Technical lens | Thesis to attack | Public evidence |',
  '|---|---|---|---|',
  ...shortlist.map((candidate) => `| [${candidate.publicHandle}](${candidate.publicProfile}) | ${candidate.lens} | ${candidate.thesisToAttack} | [project contributions](${candidate.publicEvidence}) |`),
  '',
  '## Reviewer journey',
  '',
  '1. Owner selects one thesis and named candidates.',
  '2. IP/security review selects the minimum safe two-page brief and diagram.',
  '3. Owner explicitly authorizes contact; no bulk outreach.',
  '4. Reviewer receives the narrow P02 package, not the full product.',
  '5. Optional deterministic demo follows only if requested.',
  '6. Optional P03 builder material follows only under its separate rights gate.',
  '7. Feedback is captured as objection, missing case, adjacent primitive, boundary change, and next-step recommendation.',
  '',
  '## Full research list',
  '',
  '| # | Public handle | Project | Lens | Observed contributions | Source |',
  '|---:|---|---|---|---:|---|',
  ...researchList.map((candidate, index) => `| ${index + 1} | [${candidate.publicHandle}](${candidate.publicProfile}) | ${candidate.project} | ${candidate.lens} | ${candidate.publicContributionCountObserved} | [commits](${candidate.publicEvidence}) |`)
].join('\n');
fs.writeFileSync(path.join(outputDir, 'D08_FOUNDING_REVIEWER_DISCOVERY.md'), `${markdown}\n`);
console.log(JSON.stringify({ researchList: researchList.length, shortlist: shortlist.length }));
