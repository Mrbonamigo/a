import { type McpGatewayOutcome } from './policy-client';

export interface ApprovalResponseCard {
  schemaVersion: 'aipc.mcp-approval-response.v1';
  status: 'not_required' | 'required' | 'blocked';
  title: string;
  requiredApproval?: string;
  safeNextActions: string[];
  reviewerNotes: string[];
}

export function buildApprovalResponse(result: McpGatewayOutcome): ApprovalResponseCard {
  if (result.gatewayDecision === 'allow') {
    return {
      schemaVersion: 'aipc.mcp-approval-response.v1',
      status: 'not_required',
      title: 'Tool call allowed by current policy and gateway trust state.',
      safeNextActions: ['Execute the read-only/demo-safe tool call.', 'Persist decision id and ledger event hash for evidence linkage.'],
      reviewerNotes: ['No raw prompt, token, or secret is required to understand this decision.']
    };
  }
  if (result.gatewayDecision === 'approval_required') {
    return {
      schemaVersion: 'aipc.mcp-approval-response.v1',
      status: 'required',
      title: 'Human approval required before tool execution.',
      requiredApproval: result.requiredApproval ?? 'human_approval',
      safeNextActions: ['Route to configured approver role.', 'Preserve policy hash, schema hash, and decision trace.', 'Retry only after approval artifact is present.'],
      reviewerNotes: result.warnings
    };
  }
  return {
    schemaVersion: 'aipc.mcp-approval-response.v1',
    status: 'blocked',
    title: 'Tool call denied by fail-closed gateway posture.',
    safeNextActions: ['Do not execute the tool call.', 'Inspect server trust, schema drift, approval status, and policy target match.', 'Open evidence record for reviewer-safe explanation.'],
    reviewerNotes: result.warnings
  };
}
