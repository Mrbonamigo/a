import { createHash } from 'crypto';
import { NormalizedManifest, NormalizedRule, Requirement } from '../../aipl-ast/src';

export interface CedarPolicyFile {
  path: string;
  content: string;
}

export interface CedarSourceMapEntry {
  aiplRuleId: string;
  aiplRuleName: string;
  cedarPolicyId: string;
  effect: string;
  limitations: string[];
}

export interface CedarPolicySetArtifact {
  schemaVersion: 'aipc.cedar-policy-set.v1';
  policyName: string;
  policyVersion: string;
  targetVersion: string;
  generatedAt: string;
  sourceHash: string;
  files: CedarPolicyFile[];
  sourceMap: CedarSourceMapEntry[];
  limitations: string[];
}

export function buildCedarPolicySet(manifest: NormalizedManifest): CedarPolicySetArtifact {
  const sourceHash = hashManifest(manifest);
  const policies = manifest.rules.map(renderCedarPolicy).join('\n\n');
  const schema = renderCedarSchema(manifest);
  const sourceMap = manifest.rules.map((rule, index) => ({
    aiplRuleId: rule.id,
    aiplRuleName: rule.name,
    cedarPolicyId: `aipc_${index + 1}_${safeIdentifier(rule.name)}`,
    effect: rule.effect,
    limitations: ['Cedar export maps core authorization shape; AIPC approvals, evidence export, drift, ledger, and plan/apply remain AIPC lifecycle responsibilities.']
  }));
  return {
    schemaVersion: 'aipc.cedar-policy-set.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    targetVersion: 'cedar.compat.v0.review',
    generatedAt: '2026-05-31T00:00:00.000Z',
    sourceHash,
    files: [
      { path: 'cedar/policies.cedar', content: `${policies}\n` },
      { path: 'cedar/schema.json', content: `${schema}\n` },
      { path: 'cedar/source-map.json', content: `${JSON.stringify(sourceMap, null, 2)}\n` },
      { path: 'cedar/README.md', content: renderReadme(manifest) }
    ],
    sourceMap,
    limitations: [
      'This is a compatibility/export format for buyer review and integration planning, not a claim of official Cedar certification.',
      'AIPC remains the source of truth for policy lifecycle, test, plan/apply, evidence, rollback, and drift semantics.'
    ]
  };
}

function renderCedarPolicy(rule: NormalizedRule, index: number): string {
  const permitOrForbid = rule.effect === 'allow' ? 'permit' : 'forbid';
  const actions = rule.target.actions.map((action) => `Action::${JSON.stringify(action)}`).join(', ');
  const resources = rule.target.resources.map((resource) => `Resource::${JSON.stringify(resource)}`).join(', ');
  const clauses: string[] = [];
  const maxRisk = rule.require.find((item) => item.kind === 'max_risk');
  if (maxRisk?.kind === 'max_risk') clauses.push(`context.risk_level <= ${JSON.stringify(maxRisk.level)}`);
  if (rule.require.some((item) => item.kind === 'approval')) clauses.push('context.approval_present == true');
  if (rule.require.some((item) => item.kind === 'audit')) clauses.push('context.audit_level in ["standard", "full"]');
  const when = clauses.length ? `\nwhen {\n  ${clauses.join(' &&\n  ')}\n}` : '';
  return `@id("aipc_${index + 1}_${safeIdentifier(rule.name)}")\n${permitOrForbid}(\n  principal,\n  action in [${actions}],\n  resource in [${resources}]\n)${when};`;
}

function renderCedarSchema(manifest: NormalizedManifest): string {
  return JSON.stringify({
    ['AipcPolicy']: {
      commonTypes: {},
      entityTypes: {
        Principal: { shape: { type: 'Record', attributes: { role: { type: 'String' } } } },
        Resource: { shape: { type: 'Record', attributes: { classification: { type: 'String' } } } },
        Action: { memberOfTypes: [] }
      },
      actions: Object.fromEntries([...new Set(manifest.rules.flatMap((rule) => rule.target.actions))].sort().map((action) => [action, { appliesTo: { principalTypes: ['Principal'], resourceTypes: ['Resource'] } }]))
    }
  }, null, 2);
}

function renderReadme(manifest: NormalizedManifest): string {
  return `# Cedar Export\n\nPolicy: ${manifest.policyName}@${manifest.version}\n\nThis bundle is generated from AIPL as an integration-ready Cedar review format. It does not replace AIPC lifecycle controls.\n`;
}

function hashManifest(manifest: NormalizedManifest): string {
  return createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
}

function safeIdentifier(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '') || 'rule';
}
