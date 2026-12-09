export interface RateLimitResult {
  allowed: boolean;
  key: string;
  limit: number;
  remaining: number;
  resetAt: string;
}

export interface RateLimiterOptions {
  limit?: number;
  windowMs?: number;
  now?: () => number;
}

interface Bucket {
  count: number;
  resetAtMs: number;
}

export function createInMemoryRateLimiter(options: RateLimiterOptions = {}) {
  const limit = options.limit ?? 120;
  const windowMs = options.windowMs ?? 60_000;
  const now = options.now ?? (() => Date.now());
  const buckets = new Map<string, Bucket>();

  return {
    check(key: string): RateLimitResult {
      const current = now();
      const bucket = buckets.get(key);
      if (!bucket || current >= bucket.resetAtMs) {
        const resetAtMs = current + windowMs;
        buckets.set(key, { count: 1, resetAtMs });
        return { allowed: true, key, limit, remaining: limit - 1, resetAt: new Date(resetAtMs).toISOString() };
      }
      bucket.count += 1;
      return { allowed: bucket.count <= limit, key, limit, remaining: Math.max(0, limit - bucket.count), resetAt: new Date(bucket.resetAtMs).toISOString() };
    },
    reset(): void {
      buckets.clear();
    }
  };
}
