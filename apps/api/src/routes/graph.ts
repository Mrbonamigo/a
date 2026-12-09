import { CompileSuccess } from '../../../../packages/compiler/src';
import { PermissionGraph, renderGraphDot, renderGraphMermaid, renderGraphRiskReviewMarkdown } from '../../../../packages/graph-engine/src';

export interface GraphApiResponse {
  schemaVersion: 'aipc.graph-api-response.v1';
  policyName: string;
  policyVersion: string;
  graph: PermissionGraph;
  exports: {
    json: PermissionGraph;
    mermaid: string;
    dot: string;
    riskReviewMarkdown: string;
  };
  buyerExplanation: {
    proves: string;
    howToInterpret: string;
    nextExport: string;
  };
}

export function buildGraphApiResponse(compiled: CompileSuccess): GraphApiResponse {
  return {
    schemaVersion: 'aipc.graph-api-response.v1',
    policyName: compiled.graph.policyName,
    policyVersion: compiled.graph.policyVersion,
    graph: compiled.graph,
    exports: {
      json: compiled.graph,
      mermaid: renderGraphMermaid(compiled.graph),
      dot: renderGraphDot(compiled.graph),
      riskReviewMarkdown: renderGraphRiskReviewMarkdown(compiled.graph)
    },
    buyerExplanation: {
      proves: 'Agents, tools, data, actions, approvals and evidence are connected into a reviewable permission graph before runtime enforcement.',
      howToInterpret: 'Start with riskPaths, then inspect edges from agent -> tool -> data/action -> approval/evidence. Critical paths need closure or explicit acceptance before production demo.',
      nextExport: compiled.graph.summary.criticalRiskPathCount > 0 ? 'graph-risk-review.md' : 'graph.json'
    }
  };
}
