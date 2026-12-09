import { createHash } from 'crypto';
import { NormalizedManifest } from '../../aipl-ast/src';

export interface MicrosoftAgtStyleExportArtifact {
  schemaVersion: 'aipc.microsoft-agt-style-export.v1';
  policyName: string;
  policyVersion: string;
  targetVersion: 'microsoft.agt-style.review-format.v0';
  generatedAt: string;
  sourceHash: string;
  formatStatus: 'integration-ready-neutral-format';
  agentControls: Array<{
    controlId: string;
    agentNames: string[];
    toolNames: string[];
    actionNames: string[];
    effect: string;
    requiredApprovals: string[];
    evidenceMode: string;
    sourceRuleId: string;
  }>;
  files: Array<{ path: string; content: string }>;
  limitations: string[];
}

export function buildMicrosoftAgtStyleExport(manifest: NormalizedManifest): MicrosoftAgtStyleExportArtifact {
  const agentNames = manifest.agentic?.agents.map((agent) => agent.name) ?? [];
  const toolNames = manifest.agentic?.tools.map((tool) => tool.name) ?? [];
  const controls = manifest.rules.map((rule, index) => ({
    controlId: `agt_control_${index + 1}_${safe(rule.name)}`,
    agentNames,
    toolNames: toolNames.filter((tool) => rule.target.resources.some((resource) => resource.includes(tool))) || toolNames,
    actionNames: rule.target.actions,
    effect: rule.effect,
    requiredApprovals: rule.require.filter((item) => item.kind === 'approval').map((item) => item.kind === 'approval' ? String(item.mode) : ''),
    evidenceMode: rule.require.some((item) => item.kind === 'audit') ? 'audit-bound' : 'decision-only',
    sourceRuleId: rule.id
  }));
  const envelope = {
    policy: { name: manifest.policyName, version: manifest.version, sourceHash: hashManifest(manifest) },
    controls,
    defaults: { finalEffect: manifest.defaultEffect, failMode: 'closed-recommended' }
  };
  return {
    schemaVersion: 'aipc.microsoft-agt-style-export.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    targetVersion: 'microsoft.agt-style.review-format.v0',
    generatedAt: '2026-05-31T00:00:00.000Z',
    sourceHash: hashManifest(manifest),
    formatStatus: 'integration-ready-neutral-format',
    agentControls: controls,
    files: [
      { path: 'microsoft-agt-style/agent-governance-controls.json', content: `${JSON.stringify(envelope, null, 2)}\n` },
      { path: 'microsoft-agt-style/source-map.json', content: `${JSON.stringify(controls.map((control) => ({ controlId: control.controlId, sourceRuleId: control.sourceRuleId })), null, 2)}\n` },
      { path: 'microsoft-agt-style/README.md', content: '# Microsoft AGT-style Export\n\nNeutral compatibility format for buyer review. This is not an official Microsoft integration or certification claim.\n' }
    ],
    limitations: [
      'Neutral export adapter only. Do not claim Microsoft certification or official AgentID compatibility without formal validation.',
      'Buyer-specific mapping is expected for identity provider, KMS, SIEM, and runtime control surfaces.'
    ]
  };
}

function hashManifest(manifest: NormalizedManifest): string {
  return createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
}

function safe(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '') || 'control';
}
