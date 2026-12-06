type RateEntry = { count: number; reset: number };

// Keeps memory bounded when many distinct clients hit a public endpoint.
const MAX_TRACKED_KEYS = 10_000;

function pruneExpired(store: Map<string, RateEntry>, now: number): void {
  for (const [key, entry] of store) {
    if (now > entry.reset) store.delete(key);
  }
}

type RateLimiterOptions = {
  windowMs?: number;
  max?: number;
  /** Bucket key for a request. Defaults to the client IP; return a constant for a global cap. */
  keyFor?: (req: Request) => string;
};

export function clientIpKey(req: Request): string {
  return req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip") || "unknown";
}

function createRateLimiter({
  windowMs = 60_000,
  max = 60,
  keyFor = clientIpKey,
}: RateLimiterOptions = {}): (req: Request) => Response | null {
  const store = new Map<string, RateEntry>();

  return function rateLimit(req: Request): Response | null {
    const now = Date.now();
    const key = keyFor(req);

    const entry = store.get(key);
    if (!entry || now > entry.reset) {
      if (!entry && store.size >= MAX_TRACKED_KEYS) pruneExpired(store, now);
      store.set(key, { count: 1, reset: now + windowMs });
      return null;
    }

    if (entry.count >= max) {
      const retryAfter = Math.ceil((entry.reset - now) / 1000);
      return new Response(JSON.stringify({ error: "Too Many Requests" }), {
        status: 429,
        headers: { "Content-Type": "application/json", "Retry-After": String(retryAfter) },
      });
    }

    entry.count += 1;
    store.set(key, entry);
    return null;
  };
}

export default createRateLimiter;
