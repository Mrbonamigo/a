import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { ArtifactIntegrityCheck, ArtifactRef, ArtifactStoreContract, ArtifactStorageMode, buildArtifactManifest, sha256Buffer } from './object-storage-contract';

export interface LocalArtifactStoreOptions {
  root: string;
  mode?: ArtifactStorageMode;
  defaultEncryptionMode?: 'none' | 'local-env-key' | 'buyer-kms-adapter';
}

export class LocalArtifactStore implements ArtifactStoreContract {
  readonly mode: ArtifactStorageMode;
  readonly root: string;
  private readonly refs = new Map<string, ArtifactRef>();
  private readonly defaultEncryptionMode: 'none' | 'local-env-key' | 'buyer-kms-adapter';

  constructor(options: LocalArtifactStoreOptions) {
    this.root = resolve(options.root);
    this.mode = options.mode ?? 'local-filesystem';
    this.defaultEncryptionMode = options.defaultEncryptionMode ?? 'none';
    mkdirSync(this.root, { recursive: true });
  }

  writeArtifact(key: string, content: any, metadata: Partial<ArtifactRef> = {}): ArtifactRef {
    const safeKey = normalizeArtifactKey(key);
    const buffer = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    const path = join(this.root, safeKey);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, buffer);
    const ref: ArtifactRef = {
      key: safeKey,
      kind: metadata.kind ?? 'demo-artifact',
      contentType: metadata.contentType ?? 'application/octet-stream',
      bytes: buffer.byteLength,
      sha256: sha256Buffer(buffer),
      createdAt: metadata.createdAt ?? new Date().toISOString(),
      redactionProfile: metadata.redactionProfile ?? 'none',
      encryption: metadata.encryption ?? { mode: this.defaultEncryptionMode },
      metadata: metadata.metadata
    };
    this.refs.set(safeKey, ref);
    return ref;
  }

  writeJsonArtifact(key: string, value: unknown, metadata: Partial<ArtifactRef> = {}): ArtifactRef {
    return this.writeArtifact(key, `${JSON.stringify(value, null, 2)}\n`, { ...metadata, contentType: metadata.contentType ?? 'application/json' });
  }

  readArtifact(key: string): any {
    return readFileSync(join(this.root, normalizeArtifactKey(key)));
  }

  exists(key: string): boolean {
    return existsSync(join(this.root, normalizeArtifactKey(key)));
  }

  verify(ref: ArtifactRef): ArtifactIntegrityCheck {
    const path = join(this.root, normalizeArtifactKey(ref.key));
    if (!existsSync(path)) {
      return { key: ref.key, expectedSha256: ref.sha256, status: 'missing', message: 'Artifact is missing from storage root.' };
    }
    const actualSha256 = sha256Buffer(readFileSync(path));
    return {
      key: ref.key,
      expectedSha256: ref.sha256,
      actualSha256,
      status: actualSha256 === ref.sha256 ? 'match' : 'tampered',
      message: actualSha256 === ref.sha256 ? 'Artifact checksum matches manifest.' : 'Artifact checksum does not match manifest.'
    };
  }

  manifest() {
    return buildArtifactManifest({ storageMode: this.mode, root: this.root, artifacts: Array.from(this.refs.values()) });
  }

  discoverExisting(): ArtifactRef[] {
    const discovered: ArtifactRef[] = [];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const absolute = join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(absolute);
        } else {
          const key = absolute.slice(this.root.length + 1).replace(/\\/g, '/');
          const buffer = readFileSync(absolute);
          const ref: ArtifactRef = {
            key,
            kind: 'demo-artifact',
            contentType: key.endsWith('.json') ? 'application/json' : key.endsWith('.md') ? 'text/markdown' : 'application/octet-stream',
            bytes: buffer.byteLength,
            sha256: sha256Buffer(buffer),
            createdAt: new Date(0).toISOString(),
            redactionProfile: 'none',
            encryption: { mode: 'none' }
          };
          this.refs.set(key, ref);
          discovered.push(ref);
        }
      }
    };
    if (existsSync(this.root)) walk(this.root);
    return discovered;
  }
}

export function createLocalArtifactStore(options: LocalArtifactStoreOptions): LocalArtifactStore {
  return new LocalArtifactStore(options);
}

export function verifyArtifactRefs(store: ArtifactStoreContract, refs: ArtifactRef[]): ArtifactIntegrityCheck[] {
  return refs.map((ref) => store.verify(ref));
}

export function buildBackupArtifactPayload(input: { state: unknown; manifest: unknown; createdAt?: string; note?: string }) {
  return {
    schemaVersion: 'aipc.state-backup.v1',
    createdAt: input.createdAt ?? new Date().toISOString(),
    note: input.note ?? 'Backup payload contains state and artifact manifest. Buyer-managed secrets and KMS keys are intentionally excluded.',
    state: input.state,
    artifactManifest: input.manifest
  };
}

function normalizeArtifactKey(key: string): string {
  const normalized = key.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized || normalized.includes('..')) throw new Error(`Unsafe artifact key '${key}'.`);
  return normalized;
}
