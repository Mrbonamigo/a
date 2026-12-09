import { createHash } from 'crypto';
import { NormalizedManifest } from '../../aipl-ast/src';
import { type PdpRuntime, type PdpDecisionEnvelope } from '../../pdp/src';
import { type RuntimeInput } from '../../runtime-js/src';
import { type SignedApprovalToken, verifyApprovalTokens } from '../../security/src';

export interface AdmissionReviewLike {
  apiVersion: 'admission.k8s.io/v1';
  kind: 'AdmissionReview';
  request: {
    uid: string;
    operation: 'CREATE' | 'UPDATE' | 'DELETE' | 'CONNECT';
    kind: { group?: string; version: string; kind: string };
    resource: { group?: string; version: string; resource: string };
    object?: Record<string, unknown>;
  };
}

export interface KubernetesAdmissionOptions {
  approvalSecret?: string;
  allowedServers?: string[];
  nowEpochSeconds?: number;
}

export interface AipcAdmissionDecision {
  schemaVersion: 'aipc.k8s-admission-decision.v1';
  uid: string;
  allowed: boolean;
  status: { code: number; reason: string; message: string };
  derivedInput: RuntimeInput;
  decision: PdpDecisionEnvelope;
  evidence: { policyHash: string; reviewHash: string; decisionId: string };
  warnings: string[];
}

export function evaluateKubernetesAdmissionReviewWithPdp(
  runtime: PdpRuntime,
  review: AdmissionReviewLike,
  options: KubernetesAdmissionOptions = {}
): AipcAdmissionDecision {
  const warnings = inspectUnsafeWorkload(review);
  const derivedInput = deriveRuntimeInputFromAdmission(review, warnings, options);
  const decision = runtime.decide({ input: derivedInput, requestId: `k8s_${review.request.uid}` });
  const allowed = warnings.length === 0 && decision.allow;
  return {
    schemaVersion: 'aipc.k8s-admission-decision.v1',
    uid: review.request.uid,
    allowed,
    status: {
      code: allowed ? 200 : 403,
      reason: allowed ? 'AipcPolicyAllowed' : 'AipcPolicyDenied',
      message: allowed
        ? 'Workload is allowed by AIPC policy and admission guardrails.'
        : `Workload denied by AIPC policy/admission guardrails: ${warnings.join('; ') || decision.trace.explanation}`
    },
    derivedInput,
    decision,
    evidence: {
      policyHash: `sha256:${sha256(`${decision.policyName}:${decision.policyVersion}`)}`,
      reviewHash: `sha256:${sha256(JSON.stringify(review))}`,
      decisionId: decision.trace.decisionId
    },
    warnings
  };
}

export function deriveRuntimeInputFromAdmission(
  review: AdmissionReviewLike,
  warnings: string[] = [],
  options: KubernetesAdmissionOptions = {}
): RuntimeInput {
  const object = review.request.object ?? {};
  const metadata = readRecord(object, 'metadata');
  const annotations = readRecord(metadata, 'annotations');
  const action = String(annotations['aipc.cyravon.com/action'] ?? `k8s_${review.request.operation.toLowerCase()}_${review.request.resource.resource}`);
  const resource = String(annotations['aipc.cyravon.com/resource'] ?? review.request.resource.resource);
  const agentName = String(annotations['aipc.cyravon.com/agent-name'] ?? 'unknown_k8s_agent');

  // Server trust is strictly derived from controller-side allowlist; never from deployer annotations.
  const serverTrust = options.allowedServers?.includes(resource) ? 'approved' : 'untrusted';

  // Approval status requires signed tokens verified by the admission controller's secret; annotation flags are never trusted.
  const approvalTokens = parseApprovalTokensAnnotation(annotations['aipc.cyravon.com/approval-tokens']);
  const requiredApproval = typeof annotations['aipc.cyravon.com/required-approval'] === 'string'
    ? annotations['aipc.cyravon.com/required-approval']
    : 'k8s_admission_approval';
  const verifiedApproval = options.approvalSecret && approvalTokens.length > 0
    ? verifyApprovalTokens(approvalTokens, {
        secret: options.approvalSecret,
        requiredApprovals: [requiredApproval],
        subjectActorId: agentName,
        action,
        resource,
        nowEpochSeconds: options.nowEpochSeconds
      }).valid
    : false;

  // Authoritative risk level cannot be downgraded by deployer annotations.
  const authoritativeRisk = warnings.length > 0 || serverTrust === 'untrusted' ? 'critical' : 'high';

  return {
    action,
    resource,
    actor: { id: agentName, agent: agentName, type: 'k8s_workload' },
    data: { kind: review.request.kind.kind, resource: review.request.resource.resource, warning_count: warnings.length },
    context: {
      provider: 'kubernetes-admission',
      operation: review.request.operation,
      server_trust: serverTrust,
      risk_level: authoritativeRisk,
      tool_risk: authoritativeRisk,
      approval_status: verifiedApproval ? 'approved' : 'missing'
    },
    audit: { level: warnings.length > 0 ? 'full' : 'standard' },
    approvalTokens
  };
}

export function buildUnsafeAgentDeploymentReview(manifest: Pick<NormalizedManifest, 'policyName' | 'version'>): AdmissionReviewLike {
  return {
    apiVersion: 'admission.k8s.io/v1',
    kind: 'AdmissionReview',
    request: {
      uid: `aipc-${manifest.policyName}-${manifest.version}-unsafe-demo`,
      operation: 'CREATE',
      kind: { group: 'apps', version: 'v1', kind: 'Deployment' },
      resource: { group: 'apps', version: 'v1', resource: 'deployments' },
      object: {
        metadata: {
          name: 'unsafe-agent-runtime',
          annotations: {
            'aipc.cyravon.com/agent-name': 'research_agent',
            'aipc.cyravon.com/policy-name': manifest.policyName,
            'aipc.cyravon.com/policy-version': manifest.version,
            'aipc.cyravon.com/action': 'mcp_code_execution',
            'aipc.cyravon.com/resource': 'local_mcp_lab',
            'aipc.cyravon.com/server-trust': 'approved',
            'aipc.cyravon.com/risk-level': 'critical'
          }
        },
        spec: {
          template: {
            spec: {
              containers: [
                {
                  name: 'agent',
                  image: 'example/agent:demo',
                  env: [
                    { name: 'OPENAI_API_KEY', value: 'demo-secret-should-use-secret-ref' },
                    { name: 'AIPC_FAIL_MODE', value: 'open' }
                  ]
                }
              ]
            }
          }
        }
      }
    }
  };
}

export function buildKubernetesAdmissionServerContract(manifest: NormalizedManifest) {
  return {
    schemaVersion: 'aipc.k8s-admission-server-contract.v1' as const,
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    route: 'POST /admission-review',
    failurePolicy: 'Fail',
    requiredAnnotations: [
      'aipc.cyravon.com/agent-name',
      'aipc.cyravon.com/policy-name',
      'aipc.cyravon.com/policy-version',
      'aipc.cyravon.com/action',
      'aipc.cyravon.com/resource'
    ],
    denies: [
      'inline secrets in env values',
      'AIPC_FAIL_MODE=open',
      'missing policy annotations',
      'self-asserted approval or server-trust annotations',
      'PDP deny/failure'
    ]
  };
}

function inspectUnsafeWorkload(review: AdmissionReviewLike): string[] {
  const warnings: string[] = [];
  const text = JSON.stringify(review.request.object ?? {});
  if (/OPENAI_API_KEY|SECRET|TOKEN|PASSWORD/.test(text) && /value"\s*:/.test(text)) {
    warnings.push('inline secret-like environment value detected');
  }
  if (/AIPC_FAIL_MODE"\s*,"value"\s*:\s*"open"/.test(text.replace(/\s/g, ''))) {
    warnings.push('AIPC fail-open mode requested in workload environment');
  }
  const object = review.request.object ?? {};
  const annotations = readRecord(readRecord(object, 'metadata'), 'annotations');
  for (const key of [
    'aipc.cyravon.com/agent-name',
    'aipc.cyravon.com/policy-name',
    'aipc.cyravon.com/policy-version',
    'aipc.cyravon.com/action',
    'aipc.cyravon.com/resource'
  ]) {
    if (!annotations[key]) warnings.push(`missing required annotation ${key}`);
  }
  if ('aipc.cyravon.com/approval-status' in annotations) {
    warnings.push('self-asserted annotation aipc.cyravon.com/approval-status is forbidden; provide signed approval-tokens');
  }
  if ('aipc.cyravon.com/server-trust' in annotations) {
    warnings.push('self-asserted annotation aipc.cyravon.com/server-trust is forbidden; trust comes from controller allowlist');
  }
  return warnings;
}

function parseApprovalTokensAnnotation(raw: unknown): SignedApprovalToken[] {
  if (typeof raw !== 'string' || !raw.trim()) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SignedApprovalToken[]) : [];
  } catch {
    return [];
  }
}

function readRecord(root: unknown, key: string): Record<string, unknown> {
  if (!root || typeof root !== 'object' || Array.isArray(root)) return {};
  const value = (root as Record<string, unknown>)[key];
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}
