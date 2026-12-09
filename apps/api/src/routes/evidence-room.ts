import { CompileSuccess } from '../../../../packages/compiler/src';
import { buildEvidenceRoomBundle, EvidenceRoomBundle } from '../../../../packages/evidence-room/src';

export interface EvidenceRoomApiResponse {
  schemaVersion: 'aipc.evidence-room-api-response.v1';
  bundle: EvidenceRoomBundle;
  buyerExplanation: {
    proves: string;
    howToInterpret: string;
    nextExport: string;
  };
}

export function buildEvidenceRoomApiResponse(compiled: CompileSuccess): EvidenceRoomApiResponse {
  const bundle = buildEvidenceRoomBundle({
    manifest: compiled.manifest,
    graph: compiled.graph,
    complianceReport: compiled.complianceReport,
    compileReport: compiled.report,
    blastRadius: compiled.blastRadius,
    uiMetadata: compiled.uiMetadata
  });
  return {
    schemaVersion: 'aipc.evidence-room-api-response.v1',
    bundle,
    buyerExplanation: {
      proves: 'Technical artifacts can be assembled into role-specific review packets with completeness scoring and limitation notes.',
      howToInterpret: 'A score above 90 is buyer-ready; lower scores should be treated as internal preview until missing evidence is generated.',
      nextExport: 'offline-review.html'
    }
  };
}
