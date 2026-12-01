const jwtSecret = ((): Uint8Array => {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.trim().length === 0) {
    throw new Error("JWT_SECRET environment variable is required");
  }
  return new TextEncoder().encode(secret);
})();

const sessionExpirationSecondsEnv = Number(process.env.JWT_SESSION_DURATION_SECONDS);
export const JWT_SESSION_EXPIRATION_SECONDS =
  Number.isFinite(sessionExpirationSecondsEnv) && sessionExpirationSecondsEnv > 0
    ? sessionExpirationSecondsEnv
    : 7200;

export const JWT_SECRET = jwtSecret;

const GUEST_SESSION_MAX_SECONDS = 3600;
const guestSessionSecondsEnv = Number(process.env.DEMO_GUEST_SESSION_SECONDS);
/**
 * Lifetime of a public guest (demo) session. Short by design: guest sessions are issued
 * without credentials, so they are capped at one hour regardless of configuration.
 */
export const GUEST_SESSION_EXPIRATION_SECONDS =
  Number.isFinite(guestSessionSecondsEnv) && guestSessionSecondsEnv > 0
    ? Math.min(Math.floor(guestSessionSecondsEnv), GUEST_SESSION_MAX_SECONDS)
    : 900;
