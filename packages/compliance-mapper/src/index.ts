import { ComplianceReport } from '../../aipl-ast/src';
import { buildComplianceLibraryReport } from '../../compliance-library/src';
import { NormalizedManifest } from '../../aipl-ast/src';

export interface ComplianceDelta {
  fromTotalControls: number;
  toTotalControls: number;
  fromCoveredControls: number;
  toCoveredControls: number;
  fromNotCoveredControls: number;
  toNotCoveredControls: number;
  postureChanged: boolean;
  gainedControls: string[];
  lostControls: string[];
}

export function buildComplianceReport(manifest: NormalizedManifest): ComplianceReport {
  return buildComplianceLibraryReport(manifest);
}

export function diffComplianceReports(before: ComplianceReport, after: ComplianceReport): ComplianceDelta {
  const beforeCovered = new Set(before.controls.filter((control) => control.status === 'covered').map((control) => `${control.framework}:${control.controlId}`));
  const afterCovered = new Set(after.controls.filter((control) => control.status === 'covered').map((control) => `${control.framework}:${control.controlId}`));

  return {
    fromTotalControls: before.summary.totalControls,
    toTotalControls: after.summary.totalControls,
    fromCoveredControls: before.summary.coveredControls,
    toCoveredControls: after.summary.coveredControls,
    fromNotCoveredControls: before.summary.notCoveredControls,
    toNotCoveredControls: after.summary.notCoveredControls,
    postureChanged: before.summary.overallPosture !== after.summary.overallPosture,
    gainedControls: [...afterCovered].filter((item) => !beforeCovered.has(item)).sort(),
    lostControls: [...beforeCovered].filter((item) => !afterCovered.has(item)).sort()
  };
}
