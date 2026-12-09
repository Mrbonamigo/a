import { join, resolve } from 'path';
import { buildComplianceReport } from '../../compliance-mapper/src';
import { buildDiligenceReport, type DiligenceReport } from '../../diligence-reporter/src';
import { type RegistryEntry, readIndex, verifyRegistryArtifactIntegrity } from '../../registry/src';
import { evaluateManifestDetailed, type DecisionTrace, type EvaluationOptions, type RuntimeInput } from '../../runtime-js/src';
import { type ComplianceReport, type NormalizedManifest, type PromotionStage } from '../../aipl-ast/src';
import { createPdpRuntime, type PdpDecisionEnvelope, type PdpFailMode } from '../../pdp/src';
import { type SignedApprovalToken } from '../../security/src';

export interface RegistrySelector {
  policyName: string;
  version?: string;
  stage?: PromotionStage;
}

export interface LoadedPolicyArtifact {
  selector: RegistrySelector;
  entry: RegistryEntry;
  manifest: NormalizedManifest;
  complianceReport: ComplianceReport;
  source: 'registry';
}

export interface PolicyEngineOptions {
  manifest?: NormalizedManifest;
  complianceReport?: ComplianceReport;
  registryDir?: string;
  selector?: RegistrySelector;
  enforcementStage?: PromotionStage;
  strictMode?: boolean;
  approvalSecret?: string;
}

export interface PolicyEngine {
  readonly policyName: string;
  readonly policyVersion: string;
  readonly enforcementStage?: PromotionStage;
  readonly source: 'manifest' | 'registry';
  decide(input: RuntimeInput, overrides?: EvaluationOptions): DecisionTrace;
  compliance(): ComplianceReport;
  diligence(input: RuntimeInput, overrides?: EvaluationOptions): DiligenceReport;
  refresh(): PolicyEngine;
}

export interface ServerResolvedAction {
  action: string;
  resource: string;
  actor?: Record<string, unknown>;
  data?: Record<string, unknown>;
  context?: Record<string, unknown>;
  audit?: { level?: string };
}

export interface ExpressStyleMiddlewareOptions {
  deriveInput?: (req: any) => RuntimeInput;
  resolveAction?: (req: any) => ServerResolvedAction;
  routeMap?: Record<string, { action: string; resource: string }>;
  approvalSecret?: string;
  onDenyStatus?: number;
  attachTraceAs?: string;
}

export function loadPolicyArtifactFromRegistry(registryDir: string, selector: RegistrySelector): LoadedPolicyArtifact {
  const root = resolve(registryDir);
  const index = readIndex(root);
  const matching = index.entries.filter((entry) => entry.policyName === selector.policyName);

  if (matching.length === 0) {
    throw new Error(`No registry entries found for policy '${selector.policyName}'.`);
  }

  const filteredByStage = selector.stage
    ? matching.filter((entry) => entry.manifestStage === selector.stage || entry.promotion?.stage === selector.stage)
    : matching;
  const candidates = selector.version
    ? filteredByStage.filter((entry) => entry.version === selector.version)
    : filteredByStage;

  if (candidates.length === 0) {
    const stageFragment = selector.stage ? ` at stage '${selector.stage}'` : '';
    const versionFragment = selector.version ? ` version '${selector.version}'` : '';
    throw new Error(`No registry entry found for policy '${selector.policyName}'${versionFragment}${stageFragment}.`);
  }

  const chosen = [...candidates].sort(compareRegistryEntries).at(-1) as RegistryEntry;
  const verified = verifyRegistryArtifactIntegrity(root, chosen);
  const manifest = JSON.parse(verified.manifestRaw) as NormalizedManifest;
  const complianceReport = JSON.parse(verified.complianceRaw) as ComplianceReport;

  return {
    selector,
    entry: chosen,
    manifest,
    complianceReport,
    source: 'registry'
  };
}

export function createPolicyEngine(options: PolicyEngineOptions): PolicyEngine {
  const loaded = loadPolicyEngineState(options);

  return {
    policyName: loaded.manifest.policyName,
    policyVersion: loaded.manifest.version,
    enforcementStage: loaded.enforcementStage,
    source: loaded.source,
    decide(input: RuntimeInput, overrides: EvaluationOptions = {}) {
      return evaluateManifestDetailed(loaded.manifest, input, {
        enforcementStage: overrides.enforcementStage ?? loaded.enforcementStage,
        approvalSecret: overrides.approvalSecret ?? options.approvalSecret,
        nowEpochSeconds: overrides.nowEpochSeconds,
        allowUnsafeSelfAssertedApprovalsForSimulationOnly: overrides.allowUnsafeSelfAssertedApprovalsForSimulationOnly
      });
    },
    compliance() {
      return loaded.complianceReport;
    },
    diligence(input: RuntimeInput, overrides: EvaluationOptions = {}) {
      const trace = evaluateManifestDetailed(loaded.manifest, input, {
        enforcementStage: overrides.enforcementStage ?? loaded.enforcementStage,
        approvalSecret: overrides.approvalSecret ?? options.approvalSecret,
        nowEpochSeconds: overrides.nowEpochSeconds,
        allowUnsafeSelfAssertedApprovalsForSimulationOnly: overrides.allowUnsafeSelfAssertedApprovalsForSimulationOnly
      });
      return buildDiligenceReport({
        manifest: loaded.manifest,
        complianceReport: loaded.complianceReport,
        compileReport: {
          summary: loaded.source === 'registry'
            ? `Loaded ${loaded.manifest.policyName}@${loaded.manifest.version} from immutable registry.`
            : `Loaded ${loaded.manifest.policyName}@${loaded.manifest.version} from in-memory manifest.`,
          diagnostics: [],
          sourceName: loaded.source === 'registry' ? `registry:${loaded.selector?.policyName ?? loaded.manifest.policyName}` : 'inline-manifest'
        },
        decisionTrace: trace,
        promotion: loaded.source === 'registry'
          ? {
              stage: loaded.entry?.promotion?.stage ?? loaded.entry?.manifestStage,
              approvedBy: loaded.entry?.promotion?.approvedBy,
              approvedAt: loaded.entry?.promotion?.approvedAt,
              changeReason: loaded.entry?.promotion?.changeReason
            }
          : undefined,
        generatedAt: new Date().toISOString()
      });
    },
    refresh() {
      if (loaded.source !== 'registry' || !loaded.registryDir || !loaded.selector) {
        return createPolicyEngine(options);
      }
      return createPolicyEngine({
        registryDir: loaded.registryDir,
        selector: loaded.selector,
        enforcementStage: loaded.enforcementStage,
        strictMode: loaded.strictMode,
        approvalSecret: options.approvalSecret
      });
    }
  };
}

export function createExpressStylePolicyMiddleware(engine: PolicyEngine, options: ExpressStyleMiddlewareOptions = {}) {
  const deriveInput = options.deriveInput ?? ((req: any) => serverSideRuntimeInputFromRequest(req, options));
  const denyStatus = options.onDenyStatus ?? 403;
  const attachTraceAs = options.attachTraceAs ?? 'policyDecision';

  return function policyMiddleware(req: any, res: any, next: any): void {
    try {
      const trace = engine.decide(deriveInput(req), {
        approvalSecret: options.approvalSecret
      });
      req[attachTraceAs] = trace;
      if (trace.finalEffect === 'allow') {
        next();
        return;
      }
      if (res && typeof res.status === 'function' && typeof res.json === 'function') {
        res.status(denyStatus).json({
          error: 'Policy denied request.',
          policyName: trace.policyName,
          policyVersion: trace.policyVersion,
          finalEffect: trace.finalEffect,
          explanation: trace.explanation,
          winningRules: trace.winningRules,
          approvalSummary: trace.approvalSummary,
          lifecycleSummary: trace.lifecycleSummary
        });
        return;
      }
      if (res && typeof res.writeHead === 'function' && typeof res.end === 'function') {
        res.writeHead(denyStatus, { 'content-type': 'application/json; charset=utf-8' });
        res.end(`${JSON.stringify({
          error: 'Policy denied request.',
          policyName: trace.policyName,
          policyVersion: trace.policyVersion,
          finalEffect: trace.finalEffect,
          explanation: trace.explanation,
          winningRules: trace.winningRules
        }, null, 2)}\n`);
        return;
      }
      next(new Error('Policy denied request.'));
    } catch (error) {
      next(error);
    }
  };
}


export interface RuntimeEnforcementClientOptions extends PolicyEngineOptions {
  failMode?: PdpFailMode;
  cacheTtlMs?: number;
  onTrace?: (trace: DecisionTrace) => void;
  onLedgerEvent?: (event: unknown) => void;
}

export interface RuntimeEnforcementClient {
  readonly policyName: string;
  readonly policyVersion: string;
  readonly failMode: PdpFailMode;
  decide(input: RuntimeInput): PdpDecisionEnvelope;
  enforce<T>(input: RuntimeInput, action: () => T): T;
  enforceAsync<T>(input: RuntimeInput, action: () => Promise<T>): Promise<T>;
}

export function createRuntimeEnforcementClient(options: RuntimeEnforcementClientOptions): RuntimeEnforcementClient {
  const loaded = loadPolicyEngineState(options);
  const failMode = options.failMode ?? 'closed';
  const pdp = createPdpRuntime(loaded.manifest, loaded.complianceReport, {
    stage: options.enforcementStage,
    failMode,
    approvalSecret: options.approvalSecret,
    cacheTtlMs: options.cacheTtlMs,
    onTrace: options.onTrace,
    onLedgerEvent: options.onLedgerEvent
  });
  return {
    policyName: loaded.manifest.policyName,
    policyVersion: loaded.manifest.version,
    failMode,
    decide(input: RuntimeInput) {
      return pdp.decide(input);
    },
    enforce<T>(input: RuntimeInput, action: () => T): T {
      const decision = pdp.decide(input);
      if (decision.finalEffect !== 'allow') {
        throw new Error(`AIPC denied ${input.action} on ${input.resource}: ${decision.trace.explanation}`);
      }
      return action();
    },
    async enforceAsync<T>(input: RuntimeInput, action: () => Promise<T>): Promise<T> {
      const decision = pdp.decide(input);
      if (decision.finalEffect !== 'allow') {
        throw new Error(`AIPC denied ${input.action} on ${input.resource}: ${decision.trace.explanation}`);
      }
      return action();
    }
  };
}

function loadPolicyEngineState(options: PolicyEngineOptions) {
  if (options.manifest) {
    return {
      manifest: options.manifest,
      complianceReport: options.complianceReport ?? buildComplianceReport(options.manifest),
      source: 'manifest' as const,
      enforcementStage: options.enforcementStage,
      strictMode: options.strictMode ?? true,
      registryDir: undefined,
      selector: undefined,
      entry: undefined
    };
  }

  if (!options.registryDir || !options.selector) {
    throw new Error('PolicyEngineOptions requires either a manifest or both registryDir and selector.');
  }

  const loaded = loadPolicyArtifactFromRegistry(options.registryDir, options.selector);
  return {
    manifest: loaded.manifest,
    complianceReport: loaded.complianceReport,
    source: 'registry' as const,
    enforcementStage: options.enforcementStage ?? options.selector.stage,
    strictMode: options.strictMode ?? true,
    registryDir: resolve(options.registryDir),
    selector: options.selector,
    entry: loaded.entry
  };
}

function compareRegistryEntries(left: RegistryEntry, right: RegistryEntry): number {
  const leftTime = Date.parse(left.registeredAt || '') || 0;
  const rightTime = Date.parse(right.registeredAt || '') || 0;
  if (leftTime !== rightTime) {
    return leftTime - rightTime;
  }
  return left.version.localeCompare(right.version, undefined, { numeric: true, sensitivity: 'base' });
}

function serverSideRuntimeInputFromRequest(req: any, options: ExpressStyleMiddlewareOptions): RuntimeInput {
  const method = String(req?.method ?? 'GET').toUpperCase();
  const rawPath = String(req?.route?.path ?? req?.path ?? req?.url ?? '/').split('?')[0] || '/';
  const routeKey = `${method} ${rawPath}`;
  const mapped = options.routeMap?.[routeKey] ?? options.routeMap?.[rawPath];
  const resolved = options.resolveAction ? options.resolveAction(req) : undefined;
  const body = req?.body && typeof req.body === 'object' ? req.body : {};
  const headerTokens = parseApprovalTokensHeader(req?.headers?.['x-aipc-approval-tokens']);

  // Server-side mapping wins; untrusted req.body.action / req.body.resource / req.body.approvals are never trusted.
  const action = resolved?.action ?? mapped?.action ?? 'unmapped_route';
  const resource = resolved?.resource ?? mapped?.resource ?? rawPath;

  return {
    action,
    resource,
    actor: resolved?.actor ?? (typeof req?.user === 'object' && req.user ? req.user : body.actor),
    data: resolved?.data ?? body.data,
    context: resolved?.context ?? body.context,
    audit: resolved?.audit ?? body.audit,
    approvalTokens: headerTokens
  };
}

function parseApprovalTokensHeader(raw: unknown): SignedApprovalToken[] {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== 'string' || !value.trim()) {
    return [];
  }
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? (parsed as SignedApprovalToken[]) : [];
  } catch {
    return [];
  }
}
