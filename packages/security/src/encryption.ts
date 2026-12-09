import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'crypto';

export interface EncryptedEnvelope {
  schemaVersion: 'aipc.encrypted-envelope.v1';
  algorithm: 'aes-256-gcm';
  keyId: string;
  iv: string;
  authTag: string;
  ciphertext: string;
  plaintextSha256: string;
}

export interface KmsAdapterContract {
  schemaVersion: 'aipc.kms-adapter-contract.v1';
  supportedProviders: Array<'aws-kms' | 'gcp-kms' | 'azure-key-vault' | 'hashicorp-vault' | 'buyer-managed'>;
  requiredOperations: string[];
  nonGoals: string[];
}

export function assertEncryptionKey(key: string | undefined): { ok: boolean; reason: string } {
  if (!key || key.trim().length < 32) {
    return { ok: false, reason: 'AIPC_ENCRYPTION_KEY must be at least 32 characters for enterprise-demo encryption-at-rest.' };
  }
  if (/change-me|placeholder|dev-secret|local-dev-only/i.test(key)) {
    return { ok: false, reason: 'AIPC_ENCRYPTION_KEY is a placeholder and must be replaced before controlled buyer demos.' };
  }
  return { ok: true, reason: 'Encryption key material is present and non-placeholder.' };
}

export function encryptString(plaintext: string, key: string, keyId = 'env:AIPC_ENCRYPTION_KEY'): EncryptedEnvelope {
  const keyCheck = assertEncryptionKey(key);
  if (!keyCheck.ok) throw new Error(keyCheck.reason);
  const iv = randomBytes(12);
  const derived = createHash('sha256').update(key).digest();
  const cipher = createCipheriv('aes-256-gcm', derived, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    schemaVersion: 'aipc.encrypted-envelope.v1',
    algorithm: 'aes-256-gcm',
    keyId,
    iv: iv.toString('base64url'),
    authTag: authTag.toString('base64url'),
    ciphertext: ciphertext.toString('base64url'),
    plaintextSha256: createHash('sha256').update(plaintext).digest('hex')
  };
}

export function decryptString(envelope: EncryptedEnvelope, key: string): string {
  const keyCheck = assertEncryptionKey(key);
  if (!keyCheck.ok) throw new Error(keyCheck.reason);
  const derived = createHash('sha256').update(key).digest();
  const decipher = createDecipheriv('aes-256-gcm', derived, Buffer.from(envelope.iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(envelope.authTag, 'base64url'));
  const plaintext = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64url')), decipher.final()]).toString('utf8');
  const hash = createHash('sha256').update(plaintext).digest('hex');
  if (hash !== envelope.plaintextSha256) throw new Error('Encrypted envelope integrity hash mismatch.');
  return plaintext;
}

export function encryptJson<T>(payload: T, key: string, keyId?: string): EncryptedEnvelope {
  return encryptString(JSON.stringify(payload), key, keyId);
}

export function decryptJson<T>(envelope: EncryptedEnvelope, key: string): T {
  return JSON.parse(decryptString(envelope, key)) as T;
}

export function buildKmsAdapterContract(): KmsAdapterContract {
  return {
    schemaVersion: 'aipc.kms-adapter-contract.v1',
    supportedProviders: ['aws-kms', 'gcp-kms', 'azure-key-vault', 'hashicorp-vault', 'buyer-managed'],
    requiredOperations: ['encrypt data key', 'decrypt data key', 'rotate key alias', 'audit key usage', 'deny plaintext key export'],
    nonGoals: [
      'AIPC does not require a specific cloud KMS provider.',
      'AIPC does not claim buyer KMS is configured until buyer environment binding is performed.'
    ]
  };
}
