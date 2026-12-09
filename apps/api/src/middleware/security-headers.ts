export interface SecurityHeaderOptions {
  frameAncestors?: string;
  connectSrc?: string[];
  allowInlineStylesForDemo?: boolean;
}

export function buildSecurityHeaders(options: SecurityHeaderOptions = {}): Record<string, string> {
  const connectSrc = ["'self'", ...(options.connectSrc ?? [])].join(' ');
  const styleSrc = options.allowInlineStylesForDemo ? "'self' 'unsafe-inline'" : "'self'";
  return {
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'cross-origin-resource-policy': 'same-origin',
    'content-security-policy': [
      "default-src 'self'",
      `connect-src ${connectSrc}`,
      "img-src 'self' data:",
      `style-src ${styleSrc}`,
      "script-src 'self'",
      `frame-ancestors ${options.frameAncestors ?? "'none'"}`
    ].join('; ')
  };
}

export function mergeSecurityHeaders(headers: Record<string, string> = {}, options?: SecurityHeaderOptions): Record<string, string> {
  return { ...buildSecurityHeaders(options), ...headers };
}
