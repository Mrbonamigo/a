import { createHash } from 'crypto';
import { ComplianceReport, NormalizedManifest, PromotionStage } from '../../aipl-ast/src';
import { evaluateManifestDetailed, type DecisionTrace, type RuntimeInput } from '../../runtime-js/src';

export type PdpFailMode = 'closed' | 'open';
export type PdpDecisionKind = 'decide' | 'trace' | 'explain' | 'batch-decide';

export interface PdpRequestEnvelope {
  requestId?: string;
  input: RuntimeInput;
  stage?: PromotionStage;
  failMode?: PdpFailMode;
  metadata?: Record<string, unknown>;
}

export interface PdpBatchRequestEnvelope {
  requestId?: string;
  decisions: PdpRequestEnvelope[];
  failMode?: PdpFailMode;
  metadata?: Record<string, unknown>;
}

export interface PdpDecisionEnvelope {
  schemaVersion: 'aipc.pdp-decision.v1';
  requestId: string;
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  finalEffect: 'allow' | 'deny';
  allow: boolean;
  deny: boolean;
  failMode: PdpFailMode;
  cached: boolean;
  trace: DecisionTrace;
  headers: Record<string, string>;
}

export interface PdpExplainEnvelope {
  schemaVersion: 'aipc.pdp-explain.v1';
  requestId: string;
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  finalEffect: 'allow' | 'deny';
  explanation: string;
  winningRules: string[];
  approvalSummary: DecisionTrace['approvalSummary'];
  lifecycleSummary: DecisionTrace['lifecycleSummary'];
  requirementFailures: Array<{ ruleName: string; expected?: string; actual?: string; details?: string }>;
  recommendedNextSteps: string[];
}

export interface PdpBatchDecisionEnvelope {
  schemaVersion: 'aipc.pdp-batch-decision.v1';
  requestId: string;
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  total: number;
  allowed: number;
  denied: number;
  decisions: PdpDecisionEnvelope[];
}

export interface PdpRuntimeSummary {
  schemaVersion: 'aipc.pdp-runtime-summary.v1';
  policyName: string;
  policyVersion: string;
  stage: string;
  endpoints: string[];
  failModeDefault: PdpFailMode;
  decisionHeaders: string[];
  batchLimit: number;
  cache: {
    enabled: boolean;
    ttlMs: number;
    keyMaterial: string[];
  };
  integrationSurfaces: string[];
  denyByDefaultRules: string[];
  approvalProtectedRules: string[];
}

export interface PdpLedgerEvent {
  type: 'PDP_DECISION_EVALUATED' | 'PDP_DECISION_DENIED' | 'PDP_BATCH_EVALUATED';
  occurredAt: string;
  policyName: string;
  policyVersion: string;
  decisionId?: string;
  requestId: string;
  finalEffect?: 'allow' | 'deny';
  evidenceHash: string;
  payload: Record<string, unknown>;
}

export interface PdpOptions {
  stage?: PromotionStage;
  failMode?: PdpFailMode;
  approvalSecret?: string;
  cacheTtlMs?: number;
  batchLimit?: number;
  onTrace?: (trace: DecisionTrace) => void;
  onLedgerEvent?: (event: PdpLedgerEvent) => void;
  now?: () => Date;
}

export class PdpContractError extends Error {
  readonly code = 'AIPC_PDP_CONTRACT_ERROR';
  readonly statusCode = 400;

  constructor(message: string) {
    super(message);
    this.name = 'PdpContractError';
  }
}

export interface PdpRuntime {
  readonly policyName: string;
  readonly policyVersion: string;
  decide(request: RuntimeInput | PdpRequestEnvelope): PdpDecisionEnvelope;
  trace(request: RuntimeInput | PdpRequestEnvelope): DecisionTrace;
  explain(request: RuntimeInput | PdpRequestEnvelope): PdpExplainEnvelope;
  batchDecide(request: PdpBatchRequestEnvelope | RuntimeInput[]): PdpBatchDecisionEnvelope;
  summary(): PdpRuntimeSummary;
}

interface CacheEntry {
  createdAt: number;
  envelope: PdpDecisionEnvelope;
}

export function createPdpRuntime(manifest: NormalizedManifest, complianceReport?: ComplianceReport, options: PdpOptions = {}): PdpRuntime {
  const cache = new Map<string, CacheEntry>();
  const defaultFailMode = options.failMode ?? 'closed';
  const serverStage = options.stage;
  const approvalSecret = options.approvalSecret;
  const cacheTtlMs = options.cacheTtlMs ?? 5_000;
  const batchLimit = options.batchLimit ?? 100;
  const now = options.now ?? (() => new Date());

  const runtime: PdpRuntime = {
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    decide(request) {
      const envelope = normalizeRequest(request, serverStage, defaultFailMode);
      const cacheKey = buildCacheKey(manifest, envelope);
      const cached = cache.get(cacheKey);
      const currentTime = now().getTime();
      const nowEpochSeconds = Math.floor(currentTime / 1000);
      if (cached && currentTime - cached.createdAt <= cacheTtlMs) {
        return { ...cached.envelope, cached: true };
      }

      try {
        const trace = evaluateManifestDetailed(manifest, envelope.input, {
          enforcementStage: serverStage,
          approvalSecret,
          nowEpochSeconds
        });
        options.onTrace?.(trace);
        const decision: PdpDecisionEnvelope = {
          schemaVersion: 'aipc.pdp-decision.v1',
          requestId: envelope.requestId ?? trace.decisionId,
          generatedAt: now().toISOString(),
          policyName: manifest.policyName,
          policyVersion: manifest.version,
          finalEffect: trace.finalEffect,
          allow: trace.finalEffect === 'allow',
          deny: trace.finalEffect === 'deny',
          failMode: defaultFailMode,
          cached: false,
          trace,
          headers: buildDecisionHeaders(trace, manifest)
        };
        cache.set(cacheKey, { createdAt: currentTime, envelope: decision });
        options.onLedgerEvent?.(buildPdpLedgerEvent(decision));
        return decision;
      } catch (error) {
        if (defaultFailMode === 'open') {
          const trace = buildSyntheticFailureTrace(manifest, envelope.input, 'allow', error);
          const decision = failureDecisionEnvelope(manifest, envelope, trace, now());
          options.onLedgerEvent?.(buildPdpLedgerEvent(decision));
          return decision;
        }
        const trace = buildSyntheticFailureTrace(manifest, envelope.input, 'deny', error);
        const decision = failureDecisionEnvelope(manifest, envelope, trace, now());
        options.onLedgerEvent?.(buildPdpLedgerEvent(decision));
        return decision;
      }
    },
    trace(request) {
      return this.decide(request).trace;
    },
    explain(request) {
      const decision = this.decide(request);
      const failed = decision.trace.traces
        .flatMap((rule) => rule.requirementChecks
          .filter((check) => !check.passed)
          .map((check) => ({ ruleName: rule.ruleName, expected: check.expected, actual: check.actual, details: check.details })));
      return {
        schemaVersion: 'aipc.pdp-explain.v1',
        requestId: decision.requestId,
        generatedAt: now().toISOString(),
        policyName: decision.policyName,
        policyVersion: decision.policyVersion,
        finalEffect: decision.finalEffect,
        explanation: decision.trace.explanation,
        winningRules: decision.trace.winningRules,
        approvalSummary: decision.trace.approvalSummary,
        lifecycleSummary: decision.trace.lifecycleSummary,
        requirementFailures: failed,
        recommendedNextSteps: buildPdpRecommendations(decision.trace)
      };
    },
    batchDecide(request) {
      if (!Array.isArray(request) && request && typeof request === 'object') {
        const rawBatch = request as unknown as Record<string, unknown>;
        if ('failMode' in rawBatch || 'stage' in rawBatch || 'enforcementStage' in rawBatch) {
          throw new PdpContractError('Client requests cannot override server failMode or enforcement stage.');
        }
      }
      const normalized: PdpBatchRequestEnvelope = Array.isArray(request)
        ? { decisions: request.map((input) => ({ input })) }
        : request;
      if (!normalized || !Array.isArray(normalized.decisions)) {
        throw new PdpContractError('PDP batch request must contain a decisions array.');
      }
      if (normalized.decisions.length > batchLimit) {
        throw new Error(`PDP batch contains ${normalized.decisions.length} decisions, above configured limit ${batchLimit}.`);
      }
      const decisions = normalized.decisions.map((item) => this.decide(item));
      const batch = {
        schemaVersion: 'aipc.pdp-batch-decision.v1' as const,
        requestId: normalized.requestId ?? `batch_${hashJson(normalized).slice(0, 16)}`,
        generatedAt: now().toISOString(),
        policyName: manifest.policyName,
        policyVersion: manifest.version,
        total: decisions.length,
        allowed: decisions.filter((item) => item.allow).length,
        denied: decisions.filter((item) => item.deny).length,
        decisions
      };
      options.onLedgerEvent?.({
        type: 'PDP_BATCH_EVALUATED',
        occurredAt: batch.generatedAt,
        policyName: manifest.policyName,
        policyVersion: manifest.version,
        requestId: batch.requestId,
        evidenceHash: `sha256:${hashJson(batch)}`,
        payload: { total: batch.total, allowed: batch.allowed, denied: batch.denied }
      });
      return batch;
    },
    summary() {
      return buildPdpRuntimeSummary(manifest, complianceReport, { failMode: defaultFailMode, cacheTtlMs, batchLimit });
    }
  };

  return runtime;
}

export function buildPdpRuntimeSummary(manifest: NormalizedManifest, _complianceReport?: ComplianceReport, options: { failMode?: PdpFailMode; cacheTtlMs?: number; batchLimit?: number } = {}): PdpRuntimeSummary {
  return {
    schemaVersion: 'aipc.pdp-runtime-summary.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    stage: manifest.lifecycle?.currentStage ?? 'draft',
    endpoints: ['/v1/decide', '/v1/trace', '/v1/explain', '/v1/batch-decide'],
    failModeDefault: options.failMode ?? 'closed',
    decisionHeaders: ['x-aipc-policy-name', 'x-aipc-policy-version', 'x-aipc-policy-stage', 'x-aipc-decision-id', 'x-aipc-final-effect'],
    batchLimit: options.batchLimit ?? 100,
    cache: {
      enabled: true,
      ttlMs: options.cacheTtlMs ?? 5_000,
      keyMaterial: ['policyName', 'policyVersion', 'stage', 'action', 'resource', 'actor', 'data', 'context', 'audit', 'approvals']
    },
    integrationSurfaces: ['node-sdk', 'python-sdk-contract', 'http-pdp', 'webhook-adapter', 'opa-bundle', 'kubernetes-admission', 'opentelemetry-hooks'],
    denyByDefaultRules: manifest.rules.filter((rule) => rule.effect === 'deny').map((rule) => rule.name),
    approvalProtectedRules: manifest.approvalModel?.rulesRequiringApproval.map((rule) => rule.ruleName) ?? []
  };
}

export function buildDecisionHeaders(trace: DecisionTrace, manifest: NormalizedManifest): Record<string, string> {
  return {
    'x-aipc-policy-name': manifest.policyName,
    'x-aipc-policy-version': manifest.version,
    'x-aipc-policy-stage': manifest.lifecycle?.currentStage ?? 'unspecified',
    'x-aipc-decision-id': trace.decisionId,
    'x-aipc-final-effect': trace.finalEffect
  };
}

export function buildPdpLedgerEvent(decision: PdpDecisionEnvelope): PdpLedgerEvent {
  return {
    type: decision.finalEffect === 'deny' ? 'PDP_DECISION_DENIED' : 'PDP_DECISION_EVALUATED',
    occurredAt: decision.generatedAt,
    policyName: decision.policyName,
    policyVersion: decision.policyVersion,
    decisionId: decision.trace.decisionId,
    requestId: decision.requestId,
    finalEffect: decision.finalEffect,
    evidenceHash: `sha256:${hashJson(decision.trace)}`,
    payload: {
      finalEffect: decision.finalEffect,
      winningRules: decision.trace.winningRules,
      approvalSummary: decision.trace.approvalSummary,
      lifecycleSummary: decision.trace.lifecycleSummary
    }
  };
}

function normalizeRequest(request: RuntimeInput | PdpRequestEnvelope, stage?: PromotionStage, failMode: PdpFailMode = 'closed'): PdpRequestEnvelope {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    throw new PdpContractError('PDP request payload must be a JSON object.');
  }
  const raw = request as unknown as Record<string, unknown>;
  if ('failMode' in raw || 'stage' in raw || 'enforcementStage' in raw) {
    throw new PdpContractError('Client requests cannot specify failMode, stage, or enforcementStage.');
  }
  if ('input' in raw) {
    const inner = raw.input;
    if (!inner || typeof inner !== 'object' || Array.isArray(inner)) {
      throw new PdpContractError('PDP request envelope.input must be an object.');
    }
    const innerRecord = inner as Record<string, unknown>;
    if ('input' in innerRecord) {
      throw new PdpContractError('Nested input.input smuggling is forbidden.');
    }
    if ('failMode' in innerRecord || 'stage' in innerRecord || 'enforcementStage' in innerRecord) {
      throw new PdpContractError('Client input cannot specify failMode, stage, or enforcementStage.');
    }
    return {
      requestId: typeof raw.requestId === 'string' ? raw.requestId : undefined,
      input: inner as RuntimeInput,
      stage,
      failMode,
      metadata: raw.metadata as Record<string, unknown> | undefined
    };
  }
  return { input: request as RuntimeInput, stage, failMode };
}

function buildCacheKey(manifest: NormalizedManifest, envelope: PdpRequestEnvelope): string {
  return hashJson({
    policyName: manifest.policyName,
    version: manifest.version,
    stage: envelope.stage,
    input: envelope.input
  });
}

function failureDecisionEnvelope(manifest: NormalizedManifest, envelope: PdpRequestEnvelope, trace: DecisionTrace, generatedAt: Date): PdpDecisionEnvelope {
  return {
    schemaVersion: 'aipc.pdp-decision.v1',
    requestId: envelope.requestId ?? trace.decisionId,
    generatedAt: generatedAt.toISOString(),
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    finalEffect: trace.finalEffect,
    allow: trace.finalEffect === 'allow',
    deny: trace.finalEffect === 'deny',
    failMode: envelope.failMode ?? 'closed',
    cached: false,
    trace,
    headers: buildDecisionHeaders(trace, manifest)
  };
}

function buildSyntheticFailureTrace(manifest: NormalizedManifest, input: RuntimeInput, finalEffect: 'allow' | 'deny', error: unknown): DecisionTrace {
  const message = error instanceof Error ? error.message : 'Unknown PDP evaluation failure.';
  return {
    decisionId: `${manifest.policyName}-${manifest.version}-pdp-failure-${hashJson({ input, message }).slice(0, 10)}`,
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    finalEffect,
    decisionMode: 'lifecycle_block',
    matchedAllow: [],
    matchedDeny: [],
    winningRules: [],
    explanation: `PDP evaluation failed and fail mode resolved to ${finalEffect}: ${message}`,
    approvalsUsed: [],
    approvalSummary: { provided: [], requiredByMatchedRules: [], status: 'not_applicable' },
    approvalVerificationMode: 'none_configured',
    lifecycleSummary: { manifestStage: manifest.lifecycle?.currentStage, allowed: false, reason: message },
    precedenceSummary: { strategy: 'pdp_failure', winningScore: 0, candidateRules: [] },
    traces: [],
    input
  };
}

function buildPdpRecommendations(trace: DecisionTrace): string[] {
  const recommendations: string[] = [];
  if (trace.finalEffect === 'deny') recommendations.push('Review denied rule, missing approval, lifecycle gate, or default-deny posture before retrying.');
  if (trace.approvalSummary.status === 'missing') recommendations.push(`Collect required approvals: ${trace.approvalSummary.requiredByMatchedRules.join(', ')}.`);
  if (!trace.lifecycleSummary.allowed) recommendations.push('Confirm the requested enforcement stage is allowed by the applied policy artifact.');
  if (recommendations.length === 0) recommendations.push('Decision is allowed; preserve decision id and trace for evidence linkage.');
  return recommendations;
}

function hashJson(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}
