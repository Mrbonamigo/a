import { AipcRuntimeConfig } from '../../config/src';

export type AipcRuntimeMode = 'development' | 'demo' | 'staging' | 'production';
export type AipcFailMode = 'closed' | 'open-for-dev-only';
export type AipcFailDecisionEffect = 'allow' | 'deny';

export interface FailModeInput {
  environment: AipcRuntimeMode;
  configuredFailMode?: AipcFailMode;
  pdpAvailable: boolean;
  policyLoaded: boolean;
  devOverride?: boolean;
  requestId?: string;
}

export interface FailModeDecision {
  schemaVersion: 'aipc.fail-mode-decision.v1';
  effect: AipcFailDecisionEffect;
  failMode: AipcFailMode;
  failClosed: boolean;
  reason: string;
  errorCode?: 'AIPC_RUNTIME_FAIL_CLOSED' | 'AIPC_POLICY_NOT_LOADED';
  requestId?: string;
  operatorAction: string;
}

export function normalizeFailModeForEnvironment(environment: AipcRuntimeMode, configured?: AipcFailMode): AipcFailMode {
  if (environment === 'production' || environment === 'staging') return 'closed';
  return configured ?? 'open-for-dev-only';
}

export function assertFailClosedForProduction(config: AipcRuntimeConfig): { ok: boolean; message: string } {
  if ((config.environment === 'production' || config.environment === 'staging') && config.security.failMode !== 'closed') {
    return {
      ok: false,
      message: 'Production-like AIPC deployments must fail closed. Set AIPC_FAIL_MODE=closed before exposing runtime decisions.'
    };
  }
  return { ok: true, message: 'Fail-closed runtime posture is compatible with this environment.' };
}

export function evaluateFailMode(input: FailModeInput): FailModeDecision {
  const failMode = normalizeFailModeForEnvironment(input.environment, input.configuredFailMode);
  if (!input.policyLoaded) {
    return {
      schemaVersion: 'aipc.fail-mode-decision.v1',
      effect: 'deny',
      failMode,
      failClosed: true,
      reason: 'Runtime policy artifact is not loaded.',
      errorCode: 'AIPC_POLICY_NOT_LOADED',
      requestId: input.requestId,
      operatorAction: 'Load a verified policy artifact or explicitly suspend the affected agent/tool.'
    };
  }
  if (!input.pdpAvailable) {
    const canOpenForDev = failMode === 'open-for-dev-only' && input.environment === 'development' && input.devOverride === true;
    return {
      schemaVersion: 'aipc.fail-mode-decision.v1',
      effect: canOpenForDev ? 'allow' : 'deny',
      failMode,
      failClosed: !canOpenForDev,
      reason: canOpenForDev ? 'Local developer override allowed a non-production fail-open path.' : 'PDP unavailable; AIPC denied by fail-closed default.',
      errorCode: canOpenForDev ? undefined : 'AIPC_RUNTIME_FAIL_CLOSED',
      requestId: input.requestId,
      operatorAction: canOpenForDev ? 'Never use this override outside local development.' : 'Restore PDP/registry availability or roll back to a known-good policy version.'
    };
  }
  return {
    schemaVersion: 'aipc.fail-mode-decision.v1',
    effect: 'allow',
    failMode,
    failClosed: failMode === 'closed',
    reason: 'PDP and verified policy artifact are available.',
    requestId: input.requestId,
    operatorAction: 'Continue normal policy decision flow.'
  };
}
