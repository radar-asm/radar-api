import createRateLimiter from "../../middlewares/rateLimit";
import { Router } from "../composition/router";
import type { DemoController } from "./controller";

/**
 * Abuse controls for public guest-session issuance. Issuing a session only reads the
 * demo identity (cached) and signs a JWT, so the cost per request is small; the limits
 * keep token minting bounded per client and in total.
 */
export const GUEST_SESSION_RATE_LIMITS = {
  perClient: { windowMs: 10 * 60_000, max: 10 },
  global: { windowMs: 60_000, max: 120 },
} as const;

export function createDemoRouter(demoController: DemoController): Router {
  const router = new Router();
  const perClientLimit = createRateLimiter(GUEST_SESSION_RATE_LIMITS.perClient);
  const globalLimit = createRateLimiter({
    ...GUEST_SESSION_RATE_LIMITS.global,
    keyFor: (): string => "global",
  });

  router.post("/api/auth/guest", async (req): Promise<Response> => {
    const limited = perClientLimit(req) ?? globalLimit(req);
    if (limited) return limited;
    return demoController.createGuestSession(req);
  });

  return router;
}
