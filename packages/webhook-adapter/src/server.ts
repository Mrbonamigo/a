import { type PdpRuntime } from '../../pdp/src';
import { evaluateWebhookWithPdp, type WebhookAdapterReport, type WebhookDecisionRequest } from './index';

export interface WebhookAdapterService {
  readonly schemaVersion: 'aipc.webhook-adapter-service.v1';
  readonly policyName: string;
  readonly policyVersion: string;
  handle(event: WebhookDecisionRequest): WebhookAdapterReport;
  activity(): WebhookAdapterReport[];
}

export function createWebhookAdapterService(runtime: PdpRuntime): WebhookAdapterService {
  const records: WebhookAdapterReport[] = [];
  return {
    schemaVersion: 'aipc.webhook-adapter-service.v1',
    policyName: runtime.policyName,
    policyVersion: runtime.policyVersion,
    handle(event) {
      const report = evaluateWebhookWithPdp(runtime, event);
      records.push(report);
      return report;
    },
    activity() {
      return [...records];
    }
  };
}

export function buildWebhookAdapterDemoRequest(): WebhookDecisionRequest {
  return {
    provider: 'custom-agent-runtime',
    eventType: 'agent.action.requested',
    payload: {
      action: 'mcp_read_tool_call',
      resource: 'approved_mcp_gateway',
      actor: { agent: 'research_agent', type: 'runtime_agent' },
      data: { tool: 'mcp.web_search' },
      context: { server_trust: 'approved', risk_level: 'medium', tool_risk: 'medium', approval_status: 'missing' },
      audit: { level: 'standard' }
    }
  };
}
