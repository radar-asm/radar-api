import { describe, expect, spyOn, test } from "bun:test";
import { SignJWT } from "jose";
import { isPremium, requireAuth } from "../../middlewares/permision"; // Ajustá la ruta
import { JWT_SECRET } from "../../src/auth";

// Helper local para firmar tokens de prueba
async function createTestToken(
  payload: Record<string, unknown>,
  expiresIn = "1h",
): Promise<string> {
  return await new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256" })
    .setExpirationTime(expiresIn)
    .sign(JWT_SECRET);
}

describe("Middleware: Authentication & Premium Guard (requireAuth / isPremium)", () => {
  const validPayload = {
    purpose: "session",
    userId: 10,
    tenantId: 1,
    role: "user",
    planTier: "premium",
    userStatus: "active",
  };

  describe("requireAuth", () => {
    test("Debe retornar HTTP 401 si falta el header Authorization o el token Bearer", async () => {
      const reqNoHeader = new Request("https://api.radar.com/data");
      const resNoHeader = await requireAuth(reqNoHeader);

      expect(resNoHeader.errorResponse).toBeDefined();
      expect(resNoHeader.errorResponse?.status).toBe(401);

      const reqBadHeader = new Request("https://api.radar.com/data", {
        headers: { authorization: "Basic 12345" },
      });
      const resBadHeader = await requireAuth(reqBadHeader);

      expect(resBadHeader.errorResponse?.status).toBe(401);
    });

    test("Debe retornar HTTP 401 si el token expiró o la firma es inválida", async () => {
      const expiredToken = await createTestToken(validPayload, "-1s");
      const req = new Request("https://api.radar.com/data", {
        headers: { authorization: `Bearer ${expiredToken}` },
      });

      const res = await requireAuth(req);

      expect(res.errorResponse).toBeDefined();
      expect(res.errorResponse?.status).toBe(401);
    });

    test("No debe escribir en los logs el token ni sus claims", async () => {
      const logSpy = spyOn(console, "log");
      const errorSpy = spyOn(console, "error");
      try {
        const validToken = await createTestToken(validPayload);
        const expiredToken = await createTestToken(validPayload, "-1s");

        await requireAuth(
          new Request("https://api.radar.com/data", {
            headers: { authorization: `Bearer ${validToken}` },
          }),
        );
        await requireAuth(
          new Request("https://api.radar.com/data", {
            headers: { authorization: `Bearer ${expiredToken}` },
          }),
        );

        const logged = [...logSpy.mock.calls, ...errorSpy.mock.calls]
          .flat()
          .map((arg) => (typeof arg === "string" ? arg : Bun.inspect(arg)))
          .join("\n");

        expect(logged).not.toContain(validToken);
        expect(logged).not.toContain(expiredToken);
        expect(logged).not.toContain("tenantId");
        expect(logged).not.toContain("planTier");
      } finally {
        logSpy.mockRestore();
        errorSpy.mockRestore();
      }
    });

    test("Debe rechazar tokens que no sean de propósito 'session'", async () => {
      const badPurposeToken = await createTestToken({ ...validPayload, purpose: "reset_password" });
      const req = new Request("https://api.radar.com/data", {
        headers: { authorization: `Bearer ${badPurposeToken}` },
      });

      const res = await requireAuth(req);

      expect(res.errorResponse).toBeDefined();
      expect(res.errorResponse?.status).toBe(401);
    });

    test("Debe rechazar claims con tipos o valores fuera de especificación (userId string, rol inválido, etc.)", async () => {
      const badClaimsToken = await createTestToken({
        ...validPayload,
        userId: "10", // Debería ser number
      });

      const req = new Request("https://api.radar.com/data", {
        headers: { authorization: `Bearer ${badClaimsToken}` },
      });

      const res = await requireAuth(req);

      expect(res.errorResponse).toBeDefined();
      expect(res.errorResponse?.status).toBe(401);
    });

    test("No usa el estado del JWT como fuente de verdad de autorización", async () => {
      const unverifiedToken = await createTestToken({
        ...validPayload,
        userStatus: "unverified",
      });

      const req = new Request("https://api.radar.com/data", {
        headers: { authorization: `Bearer ${unverifiedToken}` },
      });

      const res = await requireAuth(req);

      expect(res.errorResponse).toBeUndefined();
      expect(res.context?.userStatus).toBe("unverified");
    });

    test("Debe validar exitosamente y retornar el contexto del usuario", async () => {
      const validToken = await createTestToken(validPayload);
      const req = new Request("https://api.radar.com/data", {
        headers: { authorization: `Bearer ${validToken}` },
      });

      const res = await requireAuth(req);

      expect(res.errorResponse).toBeUndefined();
      expect(res.context).toBeDefined();
      expect(res.context?.userId).toBe(10);
      expect(res.context?.tenantId).toBe(1);
      expect(res.context?.planTier).toBe("premium");
    });
  });

  describe("isPremium", () => {
    test("Debe retornar HTTP 403 si el planTier del usuario es 'free'", async () => {
      const freeToken = await createTestToken({
        ...validPayload,
        planTier: "free",
      });

      const req = new Request("https://api.radar.com/metrics/history", {
        headers: { authorization: `Bearer ${freeToken}` },
      });

      const response = await isPremium(req);

      expect(response).not.toBeNull();
      expect(response?.status).toBe(403);
    });

    test("Debe retornar null (permitir acceso) si el planTier es 'premium'", async () => {
      const premiumToken = await createTestToken(validPayload);

      const req = new Request("https://api.radar.com/metrics/history", {
        headers: { authorization: `Bearer ${premiumToken}` },
      });

      const response = await isPremium(req);

      expect(response).toBeNull();
    });
  });
});
