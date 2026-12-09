import { AipcRuntimeConfig } from '../../../../packages/config/src';

export interface RateLimitBucket {
  key: string;
  windowStartedAt: number;
  count: number;
}

export interface RateLimitDecision {
  schemaVersion: 'aipc.rate-limit-decision.v1';
  allowed: boolean;
  key: string;
  remaining: number;
  resetAt: string;
}

export function evaluateRateLimit(bucket: RateLimitBucket | undefined, key: string, nowMs: number, config: AipcRuntimeConfig): { bucket: RateLimitBucket; decision: RateLimitDecision } {
  const windowMs = config.security.rateLimitWindowSeconds * 1000;
  const activeBucket = !bucket || bucket.key !== key || nowMs - bucket.windowStartedAt >= windowMs
    ? { key, windowStartedAt: nowMs, count: 0 }
    : bucket;
  const nextCount = activeBucket.count + 1;
  const allowed = nextCount <= config.security.rateLimitMaxRequests;
  const updated = { ...activeBucket, count: nextCount };
  return {
    bucket: updated,
    decision: {
      schemaVersion: 'aipc.rate-limit-decision.v1',
      allowed,
      key,
      remaining: Math.max(0, config.security.rateLimitMaxRequests - nextCount),
      resetAt: new Date(activeBucket.windowStartedAt + windowMs).toISOString()
    }
  };
}
