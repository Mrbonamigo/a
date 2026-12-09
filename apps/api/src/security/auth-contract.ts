import { AipcRuntimeConfig } from '../../../../packages/config/src';
import { verifySessionToken } from '../../../../packages/security/src';

export interface AuthDecision {
  schemaVersion: 'aipc.auth-decision.v1';
  authenticated: boolean;
  subject?: string;
  roles: string[];
  authMode: AipcRuntimeConfig['security']['authMode'];
  reason: string;
}

export function evaluateDemoAuth(
  headers: Record<string, string | string[] | undefined>,
  config: AipcRuntimeConfig,
  sessionSecret?: string
): AuthDecision {
  const authHeader = readCaseInsensitive(headers, 'authorization');
  if (authHeader && sessionSecret) {
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (match) {
      const verified = verifySessionToken(match[1].trim(), sessionSecret);
      if (verified.ok && verified.payload) {
        return {
          schemaVersion: 'aipc.auth-decision.v1',
          authenticated: true,
          subject: verified.payload.subject,
          roles: [verified.payload.role],
          authMode: config.security.authMode,
          reason: 'Authenticated through signed HMAC-SHA256 session token.'
        };
      }
    }
  }

  return {
    schemaVersion: 'aipc.auth-decision.v1',
    authenticated: false,
    roles: [],
    authMode: config.security.authMode,
    reason: 'Missing or invalid signed Bearer token or external OIDC credential; header-only role spoofing is forbidden.'
  };
}

function readCaseInsensitive(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}
