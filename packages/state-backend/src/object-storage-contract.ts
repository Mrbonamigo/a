import { createHash } from 'crypto';

export type ArtifactStorageMode = 'local-filesystem' | 's3-compatible' | 'r2-compatible' | 'minio-compatible';
export type ArtifactPersona = 'operator' | 'buyer' | 'ciso' | 'legal' | 'platform' | 'regulator';

export interface ArtifactRef {
  key: string;
  kind: 'policy-source' | 'compiled-manifest' | 'plan' | 'decision' | 'ledger-checkpoint' | 'evidence-bundle' | 'export-job' | 'backup' | 'demo-artifact';
  contentType: string;
  bytes: number;
  sha256: string;
  createdAt: string;
  redactionProfile?: ArtifactPersona | 'none';
  encryption?: {
    mode: 'none' | 'local-env-key' | 'buyer-kms-adapter';
    keyRef?: string;
  };
  metadata?: Record<string, unknown>;
}

export interface ArtifactManifest {
  schemaVersion: 'aipc.artifact-manifest.v1';
  generatedAt: string;
  storageMode: ArtifactStorageMode;
  root: string;
  artifacts: ArtifactRef[];
  checksum: string;
}

export interface ArtifactIntegrityCheck {
  key: string;
  expectedSha256: string;
  actualSha256?: string;
  status: 'match' | 'missing' | 'tampered';
  message: string;
}

export interface ArtifactStoreContract {
  mode: ArtifactStorageMode;
  root: string;
  writeArtifact(key: string, content: any, metadata?: Partial<ArtifactRef>): ArtifactRef;
  readArtifact(key: string): any;
  exists(key: string): boolean;
  verify(ref: ArtifactRef): ArtifactIntegrityCheck;
  manifest(): ArtifactManifest;
}

export interface ObjectStorageContract {
  schemaVersion: 'aipc.object-storage-contract.v1';
  supportedModes: ArtifactStorageMode[];
  requiredOperations: Array<'putObject' | 'getObject' | 'headObject' | 'deleteObject' | 'listObjects' | 'copyObject'>;
  requiredMetadata: Array<'sha256' | 'contentType' | 'createdAt' | 'redactionProfile' | 'policyName' | 'evidenceBundleId'>;
  encryptionModes: Array<'local-env-key' | 'buyer-kms-adapter'>;
  retentionBoundaries: string[];
  notes: string[];
}

export function buildObjectStorageContract(): ObjectStorageContract {
  return {
    schemaVersion: 'aipc.object-storage-contract.v1',
    supportedModes: ['local-filesystem', 's3-compatible', 'r2-compatible', 'minio-compatible'],
    requiredOperations: ['putObject', 'getObject', 'headObject', 'deleteObject', 'listObjects', 'copyObject'],
    requiredMetadata: ['sha256', 'contentType', 'createdAt', 'redactionProfile', 'policyName', 'evidenceBundleId'],
    encryptionModes: ['local-env-key', 'buyer-kms-adapter'],
    retentionBoundaries: [
      'AIPC stores evidence artifacts and checksums; buyer legal-hold/WORM retention is an integration responsibility.',
      'Raw prompts, tokens and secrets must not be written to buyer export artifacts.',
      'Backup exports include manifests and checksums, not buyer-managed KMS keys.'
    ],
    notes: [
      'The object-storage contract is intentionally S3-compatible so the same artifact layer can run on MinIO, R2 or enterprise object stores.',
      'Every evidence export declares persona, redaction profile, checksum and missing-evidence count.'
    ]
  };
}

export function buildArtifactManifest(input: { storageMode: ArtifactStorageMode; root: string; artifacts: ArtifactRef[]; generatedAt?: string }): ArtifactManifest {
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const body = {
    schemaVersion: 'aipc.artifact-manifest.v1' as const,
    generatedAt,
    storageMode: input.storageMode,
    root: input.root,
    artifacts: [...input.artifacts].sort((left, right) => left.key.localeCompare(right.key))
  };
  return { ...body, checksum: sha256Stable(body) };
}

export function verifyArtifactManifest(manifest: ArtifactManifest): { ok: boolean; expected: string; actual: string } {
  const { checksum: _checksum, ...body } = manifest;
  const actual = sha256Stable(body);
  return { ok: actual === manifest.checksum, expected: manifest.checksum, actual };
}

export function sha256Buffer(buffer: any): string {
  return createHash('sha256').update(buffer).digest('hex');
}

export function sha256Stable(value: unknown): string {
  return createHash('sha256').update(stableStringify(value)).digest('hex');
}

export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(',')}}`;
}
