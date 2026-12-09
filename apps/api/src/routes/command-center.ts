import { CompileSuccess } from '../../../../packages/compiler/src';
import { buildEvidenceRoomBundle } from '../../../../packages/evidence-room/src';
import { buildCommandCenterModel, CommandCenterModel } from '../../../../packages/ui-command-center/src';

export interface CommandCenterApiResponse {
  schemaVersion: 'aipc.command-center-api-response.v1';
  model: CommandCenterModel;
  buyerExplanation: {
    proves: string;
    howToInterpret: string;
    nextExport: string;
  };
}

export function buildCommandCenterApiResponse(compiled: CompileSuccess): CommandCenterApiResponse {
  const evidenceRoom = buildEvidenceRoomBundle({
    manifest: compiled.manifest,
    graph: compiled.graph,
    complianceReport: compiled.complianceReport,
    compileReport: compiled.report,
    blastRadius: compiled.blastRadius,
    uiMetadata: compiled.uiMetadata
  });
  const model = buildCommandCenterModel({
    manifest: compiled.manifest,
    graph: compiled.graph,
    complianceReport: compiled.complianceReport,
    compileReport: compiled.report,
    uiMetadata: compiled.uiMetadata,
    blastRadius: compiled.blastRadius,
    evidenceCompletenessScore: evidenceRoom.completeness.score
  });
  return {
    schemaVersion: 'aipc.command-center-api-response.v1',
    model,
    buyerExplanation: {
      proves: 'The product has a concrete UI contract for policy editing, graph review, planning, runtime decisions, evidence and diligence exports.',
      howToInterpret: 'Start with posture metrics, open the red or amber surfaces, then generate a persona-specific evidence-room packet.',
      nextExport: 'premium-command-center-preview.html'
    }
  };
}
