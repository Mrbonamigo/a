import { createHash } from 'crypto';
import { NormalizedManifest } from '../../aipl-ast/src';

export interface McpPolicyExportArtifact {
  schemaVersion: 'aipc.mcp-policy-export.v1';
  policyName: string;
  policyVersion: string;
  targetVersion: 'mcp-policy.review.v1';
  generatedAt: string;
  sourceHash: string;
  tools: Array<{
    name: string;
    trustTier: string;
    riskClass: string;
    allowedOperations: string[];
    defaultEffect: string;
  }>;
  rules: Array<{
    sourceRuleId: string;
    sourceRuleName: string;
    effect: string;
    actionPatterns: string[];
    resourcePatterns: string[];
    approvalRequired: boolean;
    auditRequired: boolean;
    maxRisk?: string;
  }>;
  files: Array<{ path: string; content: string }>;
  limitations: string[];
}

export function buildMcpPolicyExport(manifest: NormalizedManifest): McpPolicyExportArtifact {
  const tools = (manifest.agentic?.tools ?? []).map((tool) => ({
    name: tool.name,
    trustTier: stringField(tool.fields.trust_tier ?? tool.fields.trust_status, 'unknown'),
    riskClass: stringField(tool.fields.risk_class, 'medium'),
    allowedOperations: arrayField(tool.fields.allowed_operations ?? tool.fields.operations ?? tool.fields.scopes),
    defaultEffect: manifest.defaultEffect
  }));
  const rules = manifest.rules.map((rule) => ({
    sourceRuleId: rule.id,
    sourceRuleName: rule.name,
    effect: rule.effect,
    actionPatterns: rule.target.actions,
    resourcePatterns: rule.target.resources,
    approvalRequired: rule.require.some((item) => item.kind === 'approval'),
    auditRequired: rule.require.some((item) => item.kind === 'audit'),
    maxRisk: rule.require.find((item) => item.kind === 'max_risk')?.kind === 'max_risk' ? rule.require.find((item) => item.kind === 'max_risk')?.level : undefined
  }));
  const payload = { policy: { name: manifest.policyName, version: manifest.version, sourceHash: hashManifest(manifest) }, tools, rules, failMode: 'closed' };
  return {
    schemaVersion: 'aipc.mcp-policy-export.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    targetVersion: 'mcp-policy.review.v1',
    generatedAt: '2026-05-31T00:00:00.000Z',
    sourceHash: hashManifest(manifest),
    tools,
    rules,
    files: [
      { path: 'mcp-policy/mcp-policy.json', content: `${JSON.stringify(payload, null, 2)}\n` },
      { path: 'mcp-policy/source-map.json', content: `${JSON.stringify(rules.map((rule) => ({ sourceRuleId: rule.sourceRuleId, mcpRuleName: rule.sourceRuleName })), null, 2)}\n` },
      { path: 'mcp-policy/README.md', content: '# MCP Policy Export\n\nGenerated MCP gateway policy shape with AIPL source-map references and fail-closed default recommendation.\n' }
    ],
    limitations: [
      'MCP policy export is an integration format; live interception is provided by AIPC MCP gateway/runtime packs.',
      'Buyer environments must bind real MCP server identity and transport security.'
    ]
  };
}

function stringField(value: unknown, fallback: string): string {
  return typeof value === 'string' ? value : fallback;
}

function arrayField(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String);
  if (typeof value === 'string') return [value];
  return [];
}

function hashManifest(manifest: NormalizedManifest): string {
  return createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
}
