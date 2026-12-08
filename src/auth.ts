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

