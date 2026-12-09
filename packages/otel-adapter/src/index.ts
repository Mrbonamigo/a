import { DecisionTrace } from '../../runtime-js/src';

export interface OTelTraceEnvelope {
  schemaVersion: 'aipc.otel-trace.v1';
  traceId: string;
  spanName: string;
  attributes: Record<string, string | number | boolean>;
  events: Array<{ name: string; attributes: Record<string, string | number | boolean> }>;
  logs: Array<{ severityText: 'INFO' | 'WARN' | 'ERROR'; body: string; attributes: Record<string, string | number | boolean> }>;
}

export function buildOtelTraceEnvelope(trace: DecisionTrace, runtimeSurface = 'pdp'): OTelTraceEnvelope {
  const traceId = trace.decisionId.replace(/[^a-fA-F0-9]/g, '').padEnd(32, '0').slice(0, 32);
  const attributes = {
    'aipc.policy.name': trace.policyName,
    'aipc.policy.version': trace.policyVersion,
    'aipc.decision.id': trace.decisionId,
    'aipc.decision.effect': trace.finalEffect,
    'aipc.decision.mode': trace.decisionMode,
    'aipc.approval.status': trace.approvalSummary.status,
    'aipc.runtime.surface': runtimeSurface,
    'aipc.rule.match_count': trace.traces.filter((item) => item.matched).length
  };
  return {
    schemaVersion: 'aipc.otel-trace.v1',
    traceId,
    spanName: `AIPC ${runtimeSurface} decision`,
    attributes,
    events: trace.traces.map((rule) => ({
      name: 'aipc.rule.evaluated',
      attributes: {
        'aipc.rule.id': rule.ruleId,
        'aipc.rule.name': rule.ruleName,
        'aipc.rule.effect': rule.effect,
        'aipc.rule.outcome': rule.outcome,
        'aipc.rule.specificity': rule.specificityScore
      }
    })),
    logs: [
      {
        severityText: trace.finalEffect === 'deny' ? 'WARN' : 'INFO',
        body: trace.explanation,
        attributes: {
          'aipc.decision.id': trace.decisionId,
          'aipc.final_effect': trace.finalEffect
        }
      }
    ]
  };
}

export function buildOtelAdapterContract(): Record<string, unknown> {
  return {
    schemaVersion: 'aipc.otel-adapter-contract.v1',
    exports: ['traces', 'metrics', 'logs'],
    traceAttributes: ['aipc.policy.name', 'aipc.policy.version', 'aipc.decision.id', 'aipc.decision.effect', 'aipc.runtime.surface'],
    metricNames: ['aipc_decisions_total', 'aipc_denies_total', 'aipc_approvals_missing_total', 'aipc_decision_latency_ms'],
    logFields: ['decisionId', 'policyName', 'policyVersion', 'finalEffect', 'winningRules', 'approvalSummary']
  };
}

export * from './tracer';
