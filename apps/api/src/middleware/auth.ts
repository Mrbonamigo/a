import { createHmac, timingSafeEqual } from 'crypto';
import { assertSessionSecret, verifySessionToken } from '../../../../packages/security/src';

export type ApiRole = 'admin' | 'platform_engineer' | 'ciso' | 'legal_compliance' | 'buyer_viewer' | 'auditor';

export interface ApiSession {
  role: ApiRole;
  subject: string;
  authenticated: boolean;
  authMode: 'signed-session' | 'api-key' | 'unauthenticated';
  reason?: string;
}

export interface HeaderBag {
  [key: string]: string | string[] | undefined;
}

export interface ApiKeyEntry {
  role: ApiRole;
  subject: string;
}

export interface ApiAuthConfig {
  sessionSecret?: string;
  apiKeys?: Record<string, ApiKeyEntry>;
  nowMs?: () => number;
}

const VALID_ROLES = new Set<ApiRole>([
  'admin',
  'platform_engineer',
  'ciso',
  'legal_compliance',
  'buyer_viewer',
  'auditor'
]);

const ROLE_ALIASES: Record<string, ApiRole> = {
  admin: 'admin',
  platform: 'platform_engineer',
  platform_engineer: 'platform_engineer',
  platform_engineering: 'platform_engineer',
  ciso: 'ciso',
  legal: 'legal_compliance',
  legal_compliance: 'legal_compliance',
  buyer: 'buyer_viewer',
  buyer_viewer: 'buyer_viewer',
  auditor: 'auditor'
};

export function resolveApiSession(headers: HeaderBag = {}, authConfig: ApiAuthConfig = {}): ApiSession {
  const apiKeyHeader = readHeader(headers, 'x-api-key');
  if (apiKeyHeader && authConfig.apiKeys) {
    for (const [configuredKey, entry] of Object.entries(authConfig.apiKeys)) {
      if (configuredKey.length >= 16 && safeStringEqual(apiKeyHeader, configuredKey)) {
        return {
          role: entry.role,
          subject: entry.subject,
          authenticated: true,
          authMode: 'api-key'
        };
      }
    }
    return {
      role: 'buyer_viewer',
      subject: 'anonymous',
      authenticated: false,
      authMode: 'unauthenticated',
      reason: 'invalid_api_key'
    };
  }

  const authHeader = readHeader(headers, 'authorization');
  if (authHeader) {
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      return {
        role: 'buyer_viewer',
        subject: 'anonymous',
        authenticated: false,
        authMode: 'unauthenticated',
        reason: 'malformed_authorization_header'
      };
    }
    const token = match[1].trim();
    const secret = authConfig.sessionSecret;
    if (!secret) {
      return {
        role: 'buyer_viewer',
        subject: 'anonymous',
        authenticated: false,
        authMode: 'unauthenticated',
        reason: 'session_secret_not_configured'
      };
    }

    const nowMs = authConfig.nowMs ? authConfig.nowMs() : Date.now();
    const v1 = verifySessionToken(token, secret, nowMs);
    if (v1.ok && v1.payload) {
      const normalizedRole = ROLE_ALIASES[String(v1.payload.role).toLowerCase()];
      if (normalizedRole && VALID_ROLES.has(normalizedRole)) {
        return {
          role: normalizedRole,
          subject: v1.payload.subject,
          authenticated: true,
          authMode: 'signed-session'
        };
      }
    }

    const subRole = verifySimpleSignedToken(token, secret, nowMs);
    if (subRole) {
      return {
        role: subRole.role,
        subject: subRole.sub,
        authenticated: true,
        authMode: 'signed-session'
      };
    }

    return {
      role: 'buyer_viewer',
      subject: 'anonymous',
      authenticated: false,
      authMode: 'unauthenticated',
      reason: 'invalid_or_expired_bearer_token'
    };
  }

  // x-aipc-role and x-demo-role headers are intentionally ignored; credentials are strictly required.
  return {
    role: 'buyer_viewer',
    subject: 'anonymous',
    authenticated: false,
    authMode: 'unauthenticated',
    reason: 'missing_credentials'
  };
}

export function signApiBearerToken(input: { sub: string; role: ApiRole; secret: string; ttlSeconds?: number; nowMs?: number }): string {
  assertSessionSecret(input.secret);
  if (!VALID_ROLES.has(input.role)) {
    throw new Error(`Unsupported API role: ${input.role}`);
  }
  const nowSec = Math.floor((input.nowMs ?? Date.now()) / 1000);
  const payload = {
    sub: input.sub,
    role: input.role,
    iat: nowSec,
    exp: nowSec + (input.ttlSeconds ?? 3600)
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = createHmac('sha256', input.secret).update(encoded).digest('base64url');
  return `${encoded}.${signature}`;
}

export function readHeader(headers: HeaderBag, name: string): string | undefined {
  const direct = headers[name] ?? headers[name.toLowerCase()] ?? headers[name.toUpperCase()];
  if (Array.isArray(direct)) return direct[0];
  if (typeof direct === 'string') return direct;
  const lowered = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lowered) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

function verifySimpleSignedToken(token: string, secret: string, nowMs: number): { sub: string; role: ApiRole } | undefined {
  try {
    assertSessionSecret(secret);
    const parts = token.split('.');
    if (parts.length !== 2) return undefined;
    const [encoded, signature] = parts;
    if (!encoded || !signature) return undefined;
    const expected = createHmac('sha256', secret).update(encoded).digest('base64url');
    if (!safeStringEqual(signature, expected)) return undefined;
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      sub?: unknown;
      subject?: unknown;
      role?: unknown;
      exp?: unknown;
      expiresAt?: unknown;
    };
    const sub = typeof payload.sub === 'string' ? payload.sub : typeof payload.subject === 'string' ? payload.subject : '';
    const roleRaw = typeof payload.role === 'string' ? ROLE_ALIASES[payload.role.toLowerCase()] : undefined;
    const exp = typeof payload.exp === 'number' ? payload.exp : typeof payload.expiresAt === 'number' ? payload.expiresAt : undefined;
    if (!sub || !roleRaw || !VALID_ROLES.has(roleRaw) || exp === undefined || !Number.isFinite(exp)) {
      return undefined;
    }
    if (exp <= Math.floor(nowMs / 1000)) {
      return undefined;
    }
    return { sub, role: roleRaw };
  } catch {
    return undefined;
  }
}

function safeStringEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}
