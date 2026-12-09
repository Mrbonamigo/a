import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { createHash, timingSafeEqual } from 'crypto';
import { PromotionStage } from '../../aipl-ast/src';
import { CompileSuccess } from '../../compiler/src';

export interface PromotionMetadata {
  stage?: PromotionStage;
  proposedBy?: string;
  approvedBy?: string[];
  approvedAt?: string;
  promotedBy?: string;
  changeReason?: string;
  promotionTicket?: string;
  rollbackOf?: string;
}

export interface RegistryEntry {
  policyName: string;
  version: string;
  artifactHash: string;
  manifestHash: string;
  regoHash: string;
  complianceHash: string;
  manifestSha256?: string;
  regoSha256?: string;
  complianceReportSha256?: string;
  sourceName?: string;
  registeredAt: string;
  promotion?: PromotionMetadata;
  manifestStage?: PromotionStage;
}

export interface RegistryIndex {
  schemaVersion: string;
  entries: RegistryEntry[];
}

export interface RegisterResult {
  entry: RegistryEntry;
  artifactDir: string;
  alreadyPresent: boolean;
}

export function registerCompiledPolicy(result: CompileSuccess, registryDir: string, promotion: PromotionMetadata = {}): RegisterResult {
  const root = resolve(registryDir);
  const objectsDir = join(root, 'objects');
  const refsDir = join(root, 'refs', sanitizePath(result.manifest.policyName));
  mkdirSync(objectsDir, { recursive: true });
  mkdirSync(refsDir, { recursive: true });

  const manifestJson = `${JSON.stringify(result.manifest, null, 2)}
`;
  const rego = `${result.rego}
`;
  const reportJson = `${JSON.stringify(result.report, null, 2)}
`;
  const complianceJson = `${JSON.stringify(result.complianceReport, null, 2)}
`;

  const artifactHash = sha256(JSON.stringify({ manifest: result.manifest, rego: result.rego, complianceReport: result.complianceReport }));
  const manifestHash = sha256(manifestJson);
  const regoHash = sha256(rego);
  const complianceHash = sha256(complianceJson);
  const artifactDir = join(objectsDir, artifactHash);
  const refPath = join(refsDir, `${result.manifest.version}.json`);

  const entry: RegistryEntry = {
    policyName: result.manifest.policyName,
    version: result.manifest.version,
    artifactHash,
    manifestHash,
    regoHash,
    complianceHash,
    manifestSha256: manifestHash,
    regoSha256: regoHash,
    complianceReportSha256: complianceHash,
    sourceName: result.report.sourceName,
    registeredAt: new Date().toISOString(),
    promotion: normalizePromotionMetadata(promotion),
    manifestStage: result.manifest.lifecycle?.currentStage
  };

  if (existsSync(refPath)) {
    const existing = JSON.parse(readFileSync(refPath, 'utf8')) as RegistryEntry;
    if (existing.artifactHash !== artifactHash) {
      throw new Error(`Immutable registry violation: ${entry.policyName}@${entry.version} already points to artifact ${existing.artifactHash}, not ${artifactHash}.`);
    }
    return { entry: existing, artifactDir, alreadyPresent: true };
  }

  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, 'manifest.json'), manifestJson, 'utf8');
  writeFileSync(join(artifactDir, 'policy.rego'), rego, 'utf8');
  writeFileSync(join(artifactDir, 'compile-report.json'), reportJson, 'utf8');
  writeFileSync(join(artifactDir, 'compliance-report.json'), complianceJson, 'utf8');
  writeFileSync(join(artifactDir, 'entry.json'), `${JSON.stringify(entry, null, 2)}
`, 'utf8');
  writeFileSync(refPath, `${JSON.stringify(entry, null, 2)}
`, 'utf8');

  const index = readIndex(root);
  index.entries = index.entries.filter((existing) => !(existing.policyName === entry.policyName && existing.version === entry.version));
  index.entries.push(entry);
  index.entries.sort((left, right) => `${left.policyName}@${left.version}`.localeCompare(`${right.policyName}@${right.version}`));
  writeFileSync(join(root, 'index.json'), `${JSON.stringify(index, null, 2)}
`, 'utf8');

  return { entry, artifactDir, alreadyPresent: false };
}

export function readIndex(registryDir: string): RegistryIndex {
  const root = resolve(registryDir);
  const indexPath = join(root, 'index.json');
  if (!existsSync(indexPath)) {
    return { schemaVersion: 'aipc.registry.v0.4', entries: [] };
  }
  return JSON.parse(readFileSync(indexPath, 'utf8')) as RegistryIndex;
}

export class RegistryIntegrityError extends Error {
  readonly code = 'AIPC_REGISTRY_INTEGRITY_MISMATCH';

  constructor(message: string) {
    super(message);
    this.name = 'RegistryIntegrityError';
  }
}

export function verifyRegistryArtifactIntegrity(registryDir: string, entry: RegistryEntry): {
  manifestRaw: string;
  regoRaw: string;
  complianceRaw: string;
} {
  const root = resolve(registryDir);
  const artifactDir = join(root, 'objects', entry.artifactHash);
  const manifestPath = join(artifactDir, 'manifest.json');
  const regoPath = join(artifactDir, 'policy.rego');
  const compliancePath = join(artifactDir, 'compliance-report.json');

  if (!existsSync(manifestPath) || !existsSync(regoPath) || !existsSync(compliancePath)) {
    throw new RegistryIntegrityError(
      `AIPC_REGISTRY_INTEGRITY_MISMATCH: missing registry artifact files under ${artifactDir}.`
    );
  }

  const manifestRaw = readFileSync(manifestPath, 'utf8');
  const regoRaw = readFileSync(regoPath, 'utf8');
  const complianceRaw = readFileSync(compliancePath, 'utf8');

  const expectedManifestHash = entry.manifestSha256 ?? entry.manifestHash;
  const expectedRegoHash = entry.regoSha256 ?? entry.regoHash;
  const expectedComplianceHash = entry.complianceReportSha256 ?? entry.complianceHash;

  if (!expectedManifestHash || !safeHexEqual(sha256(manifestRaw), expectedManifestHash)) {
    throw new RegistryIntegrityError(
      `AIPC_REGISTRY_INTEGRITY_MISMATCH: manifest.json SHA-256 mismatch for ${entry.policyName}@${entry.version}.`
    );
  }
  if (!expectedRegoHash || !safeHexEqual(sha256(regoRaw), expectedRegoHash)) {
    throw new RegistryIntegrityError(
      `AIPC_REGISTRY_INTEGRITY_MISMATCH: policy.rego SHA-256 mismatch for ${entry.policyName}@${entry.version}.`
    );
  }
  if (!expectedComplianceHash || !safeHexEqual(sha256(complianceRaw), expectedComplianceHash)) {
    throw new RegistryIntegrityError(
      `AIPC_REGISTRY_INTEGRITY_MISMATCH: compliance-report.json SHA-256 mismatch for ${entry.policyName}@${entry.version}.`
    );
  }

  const parsedManifest = JSON.parse(manifestRaw);
  const parsedCompliance = JSON.parse(complianceRaw);
  const recomputedArtifactHash = sha256(
    JSON.stringify({
      manifest: parsedManifest,
      rego: regoRaw.endsWith('\n') ? regoRaw.slice(0, -1) : regoRaw,
      complianceReport: parsedCompliance
    })
  );
  if (!safeHexEqual(recomputedArtifactHash, entry.artifactHash)) {
    throw new RegistryIntegrityError(
      `AIPC_REGISTRY_INTEGRITY_MISMATCH: composite artifactHash mismatch for ${entry.policyName}@${entry.version}.`
    );
  }

  return { manifestRaw, regoRaw, complianceRaw };
}

function safeHexEqual(left: string, right: string): boolean {
  const a = Buffer.from(left.toLowerCase(), 'utf8');
  const b = Buffer.from(right.toLowerCase(), 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

function sanitizePath(value: string): string {
  return value.replace(/[^a-zA-Z0-9_\-]+/g, '_').replace(/^_+|_+$/g, '') || 'policy';
}

function normalizePromotionMetadata(input: PromotionMetadata): PromotionMetadata | undefined {
  const approvedBy = [...new Set((input.approvedBy ?? []).map((item) => item.trim()).filter(Boolean))].sort();
  const normalized: PromotionMetadata = {
    stage: input.stage,
    proposedBy: input.proposedBy?.trim() || undefined,
    approvedBy,
    approvedAt: input.approvedAt,
    promotedBy: input.promotedBy?.trim() || undefined,
    changeReason: input.changeReason?.trim() || undefined,
    promotionTicket: input.promotionTicket?.trim() || undefined,
    rollbackOf: input.rollbackOf?.trim() || undefined
  };
  if (!normalized.stage && !normalized.proposedBy && approvedBy.length === 0 && !normalized.approvedAt && !normalized.promotedBy && !normalized.changeReason && !normalized.promotionTicket && !normalized.rollbackOf) {
    return undefined;
  }
  return normalized;
}
