import { createHmac, timingSafeEqual } from 'crypto';

export type SessionRole = 'admin' | 'platform_engineer' | 'ciso' | 'legal_compliance' | 'buyer_viewer' | 'auditor' | 'runtime_service';

export interface SignedSessionPayload {
  schemaVersion: 'aipc.session-payload.v1';
  subject: string;
  role: SessionRole;
  issuedAt: number;
  expiresAt: number;
  nonce: string;
}

export interface SessionVerification {
  ok: boolean;
  payload?: SignedSessionPayload;
  reason: string;
}

export function signSessionToken(input: { subject: string; role: SessionRole; secret: string; ttlSeconds?: number; nowMs?: number; nonce?: string }): string {
  assertSessionSecret(input.secret);
  const now = Math.floor((input.nowMs ?? Date.now()) / 1000);
  const payload: SignedSessionPayload = {
    schemaVersion: 'aipc.session-payload.v1',
    subject: input.subject,
    role: input.role,
    issuedAt: now,
    expiresAt: now + (input.ttlSeconds ?? 3600),
    nonce: input.nonce ?? createNonce(input.subject, now)
  };
  const encoded = base64url(JSON.stringify(payload));
  const signature = hmac(encoded, input.secret);
  return `${encoded}.${signature}`;
}

export function verifySessionToken(token: string, secret: string, nowMs = Date.now()): SessionVerification {
  try {
    assertSessionSecret(secret);
    const [encoded, signature] = token.split('.');
    if (!encoded || !signature) return { ok: false, reason: 'Malformed signed session token.' };
    const expected = hmac(encoded, secret);
    if (!safeEqual(signature, expected)) return { ok: false, reason: 'Signed session signature mismatch.' };
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SignedSessionPayload;
    if (payload.schemaVersion !== 'aipc.session-payload.v1') return { ok: false, reason: 'Unexpected signed session schema.' };
    if (payload.expiresAt <= Math.floor(nowMs / 1000)) return { ok: false, reason: 'Signed session token expired.' };
    return { ok: true, payload, reason: 'Signed session token is valid.' };
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

export function assertSessionSecret(secret: string | undefined): void {
  if (!secret || secret.trim().length < 32 || /change-me|placeholder|dev-secret|local-dev-only/i.test(secret)) {
    throw new Error('AIPC_JWT_SECRET must be a non-placeholder 32+ character secret.');
  }
}

function createNonce(subject: string, issuedAt: number): string {
  return hmac(`${subject}:${issuedAt}:${Math.random()}`, 'aipc-local-nonce-seed').slice(0, 24);
}

function base64url(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function hmac(value: string, secret: string): string {
  return createHmac('sha256', secret).update(value).digest('base64url');
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}
