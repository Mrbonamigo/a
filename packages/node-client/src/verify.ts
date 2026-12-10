// Offline verification of AIPC decision envelopes, so an enforcement point acts on what the
// Node signed and not on what reached it over the wire. Mirrors `aipc_decision::DecisionVerifier`
// (hybrid scheme) and `aipc_authority::detached_signing_message`.
import { ECDH, createPublicKey, verify as verifySignature } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalJson, canonicalSha256, sha256Hex } from './canonical.js';

export const DECISION_SCHEME_HYBRID = 'hybrid-ecdsa-p384-ml-dsa-65-v2';
export const DECISION_SIGNATURE_DOMAIN = 'aipc.decision-signature.v1';
export const ALG_ECDSA_P384 = 'ecdsa-p384-sha384';
export const ALG_ML_DSA_65 = 'ml-dsa-65';

/** Public keys trusted to sign decisions: `aipc-authority-keys` trust file format. */
export interface DecisionTrustStore {
  keys: Array<{ keyId: string; issuerId: string; alg: string; publicKey: string }>;
}

interface DetachedSignature {
  alg: string;
  keyId: string;
  signature: string;
}

const HEX = /^(?:[0-9a-f]{2})+$/;
const bytes = (hex: unknown): Uint8Array | undefined =>
  typeof hex === 'string' && HEX.test(hex) ? Uint8Array.from(Buffer.from(hex, 'hex')) : undefined;

/** Bytes a detached signature covers. No field may contain a line break. */
export function detachedSigningMessage(fields: { domain: string; schemaVersion: string; issuerId: string; contentSha256: string; alg: string; keyId: string }): Uint8Array {
  const values = [fields.domain, fields.schemaVersion, fields.issuerId, fields.contentSha256, fields.alg, fields.keyId];
  if (values.some((value) => typeof value !== 'string' || /[\r\n]/.test(value))) {
    throw new Error('signed fields must be strings without line breaks');
  }
  return new TextEncoder().encode(
    `${fields.domain}\nschemaVersion=${fields.schemaVersion}\nissuerId=${fields.issuerId}\ncontentSha256=${fields.contentSha256}\nalg=${fields.alg}\nkeyId=${fields.keyId}\n`
  );
}

/** SHA-256 over the canonical JSON of the envelope without its signature material. */
export function decisionDigest(envelope: Record<string, unknown>): string {
  const { signatures: _signatures, ...unsigned } = envelope;
  return sha256Hex(canonicalJson({ ...unsigned, signature: '' }));
}

function verifyOne(alg: string, publicKeyHex: string, message: Uint8Array, signatureHex: string): boolean {
  const publicKey = bytes(publicKeyHex);
  const signature = bytes(signatureHex);
  if (!publicKey || !signature) return false;
  try {
    if (alg === ALG_ECDSA_P384) {
      if (signature.length !== 96) return false;
      // SEC1 compressed point (49 bytes) -> uncompressed -> JWK.
      const point = ECDH.convertKey(Buffer.from(publicKey), 'secp384r1', undefined, undefined, 'uncompressed') as Buffer;
      const key = createPublicKey({
        key: { kty: 'EC', crv: 'P-384', x: point.subarray(1, 49).toString('base64url'), y: point.subarray(49).toString('base64url') },
        format: 'jwk'
      });
      return verifySignature('sha384', message, { key, dsaEncoding: 'ieee-p1363' }, signature);
    }
    if (alg === ALG_ML_DSA_65) return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
  return false;
}

/**
 * True when `envelope` carries a valid ECDSA P-384 **and** a valid ML-DSA-65 signature, each
 * from a trusted key of the envelope's signer, over the digest of exactly these fields.
 */
export function verifyDecisionSignature(envelope: unknown, trust: DecisionTrustStore): boolean {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return false;
  const fields = envelope as Record<string, unknown>;
  const { signatureScheme, schemaVersion, signerId, signature, signatures } = fields;
  if (signatureScheme !== DECISION_SCHEME_HYBRID || typeof schemaVersion !== 'string' || typeof signerId !== 'string') return false;
  if (!Array.isArray(signatures) || typeof signature !== 'string') return false;
  let digest: string;
  try {
    digest = decisionDigest(fields);
  } catch {
    return false;
  }
  if (signature !== digest) return false;
  return [ALG_ECDSA_P384, ALG_ML_DSA_65].every((alg) =>
    (signatures as DetachedSignature[]).some((candidate) => {
      if (!candidate || candidate.alg !== alg || typeof candidate.keyId !== 'string') return false;
      let message: Uint8Array;
      try {
        message = detachedSigningMessage({ domain: DECISION_SIGNATURE_DOMAIN, schemaVersion, issuerId: signerId, contentSha256: digest, alg, keyId: candidate.keyId });
      } catch {
        return false;
      }
      return trust.keys.some(
        (key) => key.keyId === candidate.keyId && key.alg === alg && key.issuerId === signerId && verifyOne(alg, key.publicKey, message, candidate.signature)
      );
    })
  );
}

/** `toolSchemaHash` the Node computes for an MCP tool: the whole definition, canonical. */
export function toolDefinitionHash(toolDefinition: unknown): string {
  return canonicalSha256(toolDefinition);
}

/** `payloadSha256` of a decision: SHA-256 hex over the canonical JSON of the payload. */
export function payloadDigest(payload: unknown): string {
  return sha256Hex(canonicalJson(payload));
}
