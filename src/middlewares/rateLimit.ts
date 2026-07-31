type RateEntry = { count: number; reset: number };

export function createRateLimiter({ windowMs = 60_000, max = 60 } = {}): (
  req: Request,
) => Response | null {
  const store = new Map<string, RateEntry>();

  return function rateLimit(req: Request): Response | null {
    const ip = req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip") || "unknown";
    const now = Date.now();
    const key = ip;

    const entry = store.get(key);
    if (!entry || now > entry.reset) {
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
