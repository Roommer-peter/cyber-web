interface FailureBucket {
  failures: number;
  windowEndsAt: number;
  lockedUntil: number;
}

const buckets = new Map<string, FailureBucket>();
const maxFailures = 5;
const windowMs = 15 * 60 * 1000;
const maxBuckets = 20_000;

function bucketKey(type: 'ip' | 'account', value: string): string {
  return `${type}:${value.slice(0, 120).toLowerCase()}`;
}

function getBucket(key: string, now: number): FailureBucket | undefined {
  const bucket = buckets.get(key);
  if (!bucket) return undefined;
  if (bucket.lockedUntil > now) return bucket;
  if (bucket.windowEndsAt <= now) {
    buckets.delete(key);
    return undefined;
  }
  return bucket;
}

function rateKeys(request: Request, identifier: string): [string, string] {
  const forwardedIp = request.headers.get('x-real-ip') ??
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ??
    'unknown';
  return [
    bucketKey('ip', forwardedIp || 'unknown'),
    bucketKey('account', identifier || 'unknown'),
  ];
}

export function rateLimitRemaining(request: Request, identifier: string): number {
  const now = Date.now();
  return Math.max(
    0,
    ...rateKeys(request, identifier).map((key) => {
      const bucket = getBucket(key, now);
      return bucket?.lockedUntil ? Math.ceil((bucket.lockedUntil - now) / 1000) : 0;
    })
  );
}

export function recordAuthFailure(request: Request, identifier: string): void {
  const now = Date.now();
  if (buckets.size >= maxBuckets) {
    for (const [key, bucket] of buckets) {
      if (bucket.windowEndsAt <= now && bucket.lockedUntil <= now) buckets.delete(key);
    }
    while (buckets.size >= maxBuckets) {
      const oldest = buckets.keys().next().value;
      if (!oldest) break;
      buckets.delete(oldest);
    }
  }
  for (const key of rateKeys(request, identifier)) {
    const bucket = getBucket(key, now);
    const next: FailureBucket = bucket
      ? { ...bucket, failures: bucket.failures + 1 }
      : { failures: 1, windowEndsAt: now + windowMs, lockedUntil: 0 };
    if (next.failures >= maxFailures) next.lockedUntil = now + windowMs;
    buckets.set(key, next);
  }
}

export function clearAuthFailures(request: Request, identifier: string): void {
  for (const key of rateKeys(request, identifier)) buckets.delete(key);
}
