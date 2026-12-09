const DEFAULT_SENSITIVE_KEY_PATTERN = /(?:prompt|raw[_-]?prompt|api[_-]?key|apikey|password|passwd|secret|token|authorization|cookie|email|private|pii)/i;
const EMAIL_VALUE_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const BEARER_VALUE_PATTERN = /\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi;
const PROVIDER_TOKEN_PATTERN = /\bsk-[A-Za-z0-9_-]{12,}\b/g;

export interface RedactOptions {
  replacement?: string;
  extraKeyPattern?: RegExp;
  hashLongStringsOver?: number;
}

export function redactSensitiveString(value: string, hashLongStringsOver?: number): string {
  let sanitized = value
    .replace(EMAIL_VALUE_PATTERN, '[redacted-email]')
    .replace(BEARER_VALUE_PATTERN, 'Bearer [redacted-token]')
    .replace(PROVIDER_TOKEN_PATTERN, '[redacted-token]');
  if (typeof hashLongStringsOver === 'number' && sanitized.length > hashLongStringsOver) {
    sanitized = `[redacted-long-string:${sanitized.length}]`;
  }
  return sanitized;
}

export function redactSensitiveData<T>(value: T, options: RedactOptions = {}): T {
  const replacement = options.replacement ?? '[redacted]';
  const seen = new WeakSet<object>();

  const visit = (current: unknown): unknown => {
    if (typeof current === 'string') {
      return redactSensitiveString(current, options.hashLongStringsOver);
    }
    if (current === null || current === undefined || typeof current !== 'object') {
      return current;
    }
    if (seen.has(current as object)) {
      return '[circular]';
    }
    seen.add(current as object);

    if (Array.isArray(current)) {
      return current.map((item) => visit(item));
    }

    const output: Record<string, unknown> = {};
    for (const [key, inner] of Object.entries(current as Record<string, unknown>)) {
      const matchesDefault = DEFAULT_SENSITIVE_KEY_PATTERN.test(key);
      const matchesExtra = options.extraKeyPattern ? options.extraKeyPattern.test(key) : false;
      if (matchesDefault || matchesExtra) {
        output[key] = replacement;
      } else {
        output[key] = visit(inner);
      }
    }
    return output;
  };

  return visit(value) as T;
}
