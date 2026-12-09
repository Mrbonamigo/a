import { createHash } from 'crypto';
import { NormalizedManifest } from '../../aipl-ast/src';

export interface AgentRuntimeJsonExportArtifact {
  schemaVersion: 'aipc.agent-runtime-json-export.v1';
  policyName: string;
  policyVersion: string;
  targetVersion: 'agent-runtime-json.v1';
  generatedAt: string;
  sourceHash: string;
  runtimeControls: Array<{
    id: string;
    sourceRuleId: string;
    finalEffect: string;
    actions: string[];
    resources: string[];
    requirements: Array<{ kind: string; mode?: string; level?: string }>;
  }>;
  files: Array<{ path: string; content: string }>;
  limitations: string[];
}

export function buildAgentRuntimeJsonExport(manifest: NormalizedManifest): AgentRuntimeJsonExportArtifact {
  const runtimeControls = manifest.rules.map((rule) => ({
    id: rule.id.replace(/[^a-zA-Z0-9_.-]+/g, '_'),
    sourceRuleId: rule.id,
    finalEffect: rule.effect,
    actions: rule.target.actions,
    resources: rule.target.resources,
    requirements: rule.require.map((item) => item.kind === 'approval' ? { kind: item.kind, mode: String(item.mode) } : item.kind === 'audit' ? { kind: item.kind, level: item.level } : { kind: item.kind, level: item.level })
  }));
  const payload = {
    policy: { name: manifest.policyName, version: manifest.version, sourceHash: hashManifest(manifest), defaultEffect: manifest.defaultEffect },
    lifecycle: manifest.lifecycle,
    agentic: manifest.agentic,
    runtimeControls
  };
  return {
    schemaVersion: 'aipc.agent-runtime-json-export.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    targetVersion: 'agent-runtime-json.v1',
    generatedAt: '2026-05-31T00:00:00.000Z',
    sourceHash: hashManifest(manifest),
    runtimeControls,
    files: [
      { path: 'agent-runtime-json/runtime-policy.json', content: `${JSON.stringify(payload, null, 2)}\n` },
      { path: 'agent-runtime-json/source-map.json', content: `${JSON.stringify(runtimeControls.map((control) => ({ runtimeControlId: control.id, sourceRuleId: control.sourceRuleId })), null, 2)}\n` },
      { path: 'agent-runtime-json/README.md', content: '# Agent Runtime JSON Export\n\nGeneric runtime governance JSON for AgentID-like or buyer-specific agent runtimes. It is intentionally neutral and avoids official compatibility claims.\n' }
    ],
    limitations: [
      'Generic runtime JSON is intended for mapping and adapter work, not as a replacement for buyer-specific runtime SDK integration.',
      'Identity, transport security, and production authorization context must be bound in the buyer runtime.'
    ]
  };
}

function hashManifest(manifest: NormalizedManifest): string {
  return createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
}
