import { CompileSuccess } from '../../../../packages/compiler/src';
import { BlastRadiusReport, BlastRadiusScenario, buildBlastRadiusReport, renderBlastRadiusMarkdown } from '../../../../packages/blast-radius/src';

export interface BlastRadiusApiResponse {
  schemaVersion: 'aipc.blast-radius-api-response.v1';
  policyName: string;
  policyVersion: string;
  report: BlastRadiusReport;
  exports: {
    json: BlastRadiusReport;
    markdown: string;
  };
  buyerExplanation: {
    proves: string;
    howToInterpret: string;
    nextExport: string;
  };
}

export function buildBlastRadiusApiResponse(compiled: CompileSuccess, scenario?: BlastRadiusScenario): BlastRadiusApiResponse {
  const report = buildBlastRadiusReport({ manifest: compiled.manifest, graph: compiled.graph, scenario });
  return {
    schemaVersion: 'aipc.blast-radius-api-response.v1',
    policyName: report.policyName,
    policyVersion: report.policyVersion,
    report,
    exports: {
      json: report,
      markdown: renderBlastRadiusMarkdown(report)
    },
    buyerExplanation: {
      proves: 'The policy can be scored through explainable operational risk dimensions instead of a black-box risk badge.',
      howToInterpret: 'Review the overall level, then each dimension and worst-case path. Required controls should map back to AIPL approvals, evidence and runtime enforcement.',
      nextExport: 'blast-radius-report.md'
    }
  };
}
