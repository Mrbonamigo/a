import { NormalizedManifest } from '../../aipl-ast/src';

export interface KubernetesAdmissionSourceMapEntry {
  sourceRuleId: string;
  sourceRuleName: string;
  admissionActions: string[];
  admissionResources: string[];
}

export interface KubernetesAdmissionBundle {
  schemaVersion: 'aipc.k8s-admission.v1';
  policyName: string;
  policyVersion: string;
  files: Array<{ path: string; content: string }>;
  protectedActions: string[];
  sourceMap: KubernetesAdmissionSourceMapEntry[];
  metadata: { sourceHash: string; targetVersion: string; generatedAt: string };
  notes: string[];
}

export function buildKubernetesAdmissionBundle(manifest: NormalizedManifest): KubernetesAdmissionBundle {
  const appLabel = `aipc-${manifest.policyName}`.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 52);
  const protectedActions = [...new Set(manifest.rules.flatMap((rule) => rule.target.actions))].sort();
  const sourceMap: KubernetesAdmissionSourceMapEntry[] = manifest.rules.map((rule) => ({
    sourceRuleId: rule.id,
    sourceRuleName: rule.name,
    admissionActions: rule.target.actions,
    admissionResources: rule.target.resources
  }));
  const policyYaml = `apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: ${appLabel}-agent-governance\n  labels:\n    app.kubernetes.io/name: aipc\n    aipc.cyravon.com/policy-name: ${manifest.policyName}\n    aipc.cyravon.com/policy-version: ${manifest.version}\nwebhooks:\n  - name: agent-governance.aipc.cyravon.com\n    admissionReviewVersions: ["v1"]\n    sideEffects: None\n    failurePolicy: Fail\n    rules:\n      - apiGroups: ["apps", "batch", ""]\n        apiVersions: ["v1"]\n        operations: ["CREATE", "UPDATE"]\n        resources: ["deployments", "jobs", "pods", "configmaps"]\n    clientConfig:\n      service:\n        namespace: aipc-system\n        name: aipc-pdp\n        path: /v1/decide\n        port: 443\n`;
  const annotations = `# AIPC Kubernetes Admission Integration\n\nPolicy: ${manifest.policyName}@${manifest.version}\n\nRequired workload annotations:\n\n- aipc.cyravon.com/agent-name\n- aipc.cyravon.com/policy-name\n- aipc.cyravon.com/policy-version\n- aipc.cyravon.com/action\n- aipc.cyravon.com/resource\n\nProtected action surfaces:\n\n${protectedActions.map((item) => `- ${item}`).join('\n')}\n`;
  return {
    schemaVersion: 'aipc.k8s-admission.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    files: [
      { path: 'k8s/validating-webhook-configuration.yaml', content: policyYaml },
      { path: 'k8s/README.md', content: annotations },
      { path: 'k8s/source-map.json', content: `${JSON.stringify(sourceMap, null, 2)}\n` }
    ],
    protectedActions,
    sourceMap,
    metadata: { sourceHash: hashManifest(manifest), targetVersion: 'k8s.admission.v1', generatedAt: '2026-05-31T00:00:00.000Z' },
    notes: [
      'This bundle is an admission-control emitter path for enterprise deployment reviews.',
      'The webhook delegates final decisions to the AIPC PDP and should be deployed fail-closed for production agent workloads.'
    ]
  };
}

function hashManifest(manifest: NormalizedManifest): string {
  const crypto = require('crypto') as typeof import('crypto');
  return crypto.createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
}
