import { randomUUID } from 'crypto';
import { HeaderBag, readHeader } from './auth';

export interface RequestIdentity {
  requestId: string;
  traceId: string;
  source: 'incoming-header' | 'generated';
}

export function resolveRequestIdentity(headers: HeaderBag = {}, requestIdHeader = 'x-request-id'): RequestIdentity {
  const incoming = readHeader(headers, requestIdHeader) ?? readHeader(headers, 'x-aipc-request-id');
  const sanitized = sanitizeRequestId(incoming);
  const requestId = sanitized ?? `req_${randomUUID()}`;
  return {
    requestId,
    traceId: readHeader(headers, 'traceparent') ?? `trace_${requestId.replace(/^req_/, '')}`,
    source: sanitized ? 'incoming-header' : 'generated'
  };
}

function sanitizeRequestId(value?: string): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9._:-]{6,120}$/.test(trimmed)) return undefined;
  return trimmed;
}
