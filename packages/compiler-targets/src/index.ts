import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { createHash } from 'crypto';
import { NormalizedManifest } from '../../aipl-ast/src';
import { buildAgentRuntimeJsonExport } from '../../agent-runtime-json-export/src';
import { buildCedarPolicySet } from '../../cedar-emitter/src';
import { buildKubernetesAdmissionBundle } from '../../k8s-admission/src';
import { buildMcpPolicyExport } from '../../mcp-policy-export/src';
import { buildMicrosoftAgtStyleExport } from '../../microsoft-agt-export/src';
import { buildOpaBundle } from '../../opa-bundle/src';

export type CompilerTargetId = 'aipc-runtime-json' | 'opa-rego' | 'cedar' | 'mcp-policy' | 'k8s-admission' | 'microsoft-agt-style';

export interface CompilerTargetDescriptor {
  id: CompilerTargetId;
  label: string;
  status: 'implemented' | 'review-format';
  officialCompatibilityClaim: boolean;
  buyerValue: string;
  limitation: string;
}

export interface CompilerTargetArtifact {
  schemaVersion: 'aipc.compiler-target-artifact.v1';
  target: CompilerTargetId;
  policyName: string;
  policyVersion: string;
  generatedAt: string;
  sourceHash: string;
  files: Array<{ path: string; content: string }>;
  metadata: Record<string, unknown>;
  limitations: string[];
}

export interface CompilerTargetRegistry {
  schemaVersion: 'aipc.compiler-target-registry.v1';
  generatedAt: string;
  targets: CompilerTargetDescriptor[];
  guardrails: string[];
}

export function buildCompilerTargetRegistry(): CompilerTargetRegistry {
  return {
    schemaVersion: 'aipc.compiler-target-registry.v1',
    generatedAt: '2026-05-31T00:00:00.000Z',
    targets: [
      { id: 'aipc-runtime-json', label: 'AIPC Runtime JSON', status: 'implemented', officialCompatibilityClaim: true, buyerValue: 'Native runtime-neutral enforcement payload for AIPC PDP/SDK adapters.', limitation: 'Buyer runtime must bind identity and execution context.' },
      { id: 'opa-rego', label: 'OPA/Rego Bundle', status: 'implemented', officialCompatibilityClaim: true, buyerValue: 'Allows platform teams to inspect AIPL governance through OPA-compatible policy files.', limitation: 'OPA does not carry the full AIPC lifecycle/evidence semantics alone.' },
      { id: 'cedar', label: 'Cedar Review Policy Set', status: 'review-format', officialCompatibilityClaim: false, buyerValue: 'Shows how AIPL intent maps into authorization-policy style review.', limitation: 'Compatibility/export format only; not certification.' },
      { id: 'mcp-policy', label: 'MCP Policy Gateway Export', status: 'implemented', officialCompatibilityClaim: true, buyerValue: 'Feeds MCP gateway/tool mediation with policy source map, risk, approval, and audit semantics.', limitation: 'Live MCP server identity and transport security are buyer/runtime bindings.' },
      { id: 'k8s-admission', label: 'Kubernetes Admission Bundle', status: 'implemented', officialCompatibilityClaim: true, buyerValue: 'Maps AIPL intent to deployment-time review and fail-closed admission surfaces.', limitation: 'Cluster CA, service deployment, and production namespace policy remain buyer integration tasks.' },
      { id: 'microsoft-agt-style', label: 'Microsoft AGT-style Neutral Export', status: 'review-format', officialCompatibilityClaim: false, buyerValue: 'Gives strategic buyers a concrete mapping without overclaiming official compatibility.', limitation: 'Not an official Microsoft or AgentID certification.' }
    ],
    guardrails: [
      'Do not claim official Microsoft/AgentID compatibility without formal validation.',
      'Treat AIPC as the upstream source of truth for lifecycle, tests, evidence, drift, and rollback.',
      'Every export must carry source hash, policy version, generatedAt, target version, and limitations.'
    ]
  };
}

export function exportCompilerTarget(input: { manifest: NormalizedManifest; rego: string; target: CompilerTargetId }): CompilerTargetArtifact {
  const { manifest, rego, target } = input;
  const sourceHash = hashManifest(manifest);
  switch (target) {
    case 'aipc-runtime-json': return wrap(target, manifest, buildAgentRuntimeJsonExport(manifest).files, { native: true }, buildAgentRuntimeJsonExport(manifest).limitations);
    case 'opa-rego': {
      const bundle = buildOpaBundle(manifest, rego);
      return wrap(target, manifest, bundle.files, { packageName: bundle.packageName, testCommands: bundle.testCommands, sourceMap: bundle.sourceMap }, bundle.limitations);
    }
    case 'cedar': {
      const cedar = buildCedarPolicySet(manifest);
      return wrap(target, manifest, cedar.files, { targetVersion: cedar.targetVersion, sourceMap: cedar.sourceMap }, cedar.limitations);
    }
    case 'mcp-policy': {
      const mcp = buildMcpPolicyExport(manifest);
      return wrap(target, manifest, mcp.files, { targetVersion: mcp.targetVersion, tools: mcp.tools, rules: mcp.rules }, mcp.limitations);
    }
    case 'k8s-admission': {
      const k8s = buildKubernetesAdmissionBundle(manifest);
      return wrap(target, manifest, k8s.files, { protectedActions: k8s.protectedActions, sourceMap: k8s.sourceMap }, k8s.notes);
    }
    case 'microsoft-agt-style': {
      const agt = buildMicrosoftAgtStyleExport(manifest);
      return wrap(target, manifest, agt.files, { targetVersion: agt.targetVersion, formatStatus: agt.formatStatus, controls: agt.agentControls }, agt.limitations);
    }
  }
  function wrap(targetId: CompilerTargetId, currentManifest: NormalizedManifest, files: Array<{ path: string; content: string }>, metadata: Record<string, unknown>, limitations: string[]): CompilerTargetArtifact {
    return {
      schemaVersion: 'aipc.compiler-target-artifact.v1',
      target: targetId,
      policyName: currentManifest.policyName,
      policyVersion: currentManifest.version,
      generatedAt: '2026-05-31T00:00:00.000Z',
      sourceHash,
      files,
      metadata,
      limitations
    };
  }
}

export function exportAllCompilerTargets(input: { manifest: NormalizedManifest; rego: string }): CompilerTargetArtifact[] {
  return buildCompilerTargetRegistry().targets.map((target) => exportCompilerTarget({ manifest: input.manifest, rego: input.rego, target: target.id }));
}

export function writeCompilerTargetArtifacts(artifacts: CompilerTargetArtifact[], outDir: string): string[] {
  const written: string[] = [];
  for (const artifact of artifacts) {
    for (const file of artifact.files) {
      const fullPath = join(outDir, artifact.target, file.path);
      mkdirSync(dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, file.content, 'utf8');
      written.push(fullPath);
    }
    const manifestPath = join(outDir, artifact.target, 'aipc-target-manifest.json');
    mkdirSync(dirname(manifestPath), { recursive: true });
    writeFileSync(manifestPath, `${JSON.stringify({ ...artifact, files: artifact.files.map((file) => ({ path: file.path, sha256: createHash('sha256').update(file.content).digest('hex') })) }, null, 2)}\n`, 'utf8');
    written.push(manifestPath);
  }
  const registryPath = join(outDir, 'target-registry.json');
  mkdirSync(dirname(registryPath), { recursive: true });
  writeFileSync(registryPath, `${JSON.stringify(buildCompilerTargetRegistry(), null, 2)}\n`, 'utf8');
  written.push(registryPath);
  return written;
}

function hashManifest(manifest: NormalizedManifest): string {
  return createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
}
