import { expect, test } from "bun:test";
import { SignJWT } from "jose";
import { JWT_SECRET } from "../../src/auth";
import { Router } from "../../src/composition/router";
import { requireAuth } from "../../middlewares/permision";
import { PostgresTenantRepository } from "../../src/tenants/repository";

test("legacy guest session claims are rejected", async (): Promise<void> => {
  const token = await new SignJWT({
    purpose: "session",
    userId: 1,
    tenantId: 1,
    role: "user",
    tenant_type: "company_internal",
    planTier: "premium",
    userStatus: "active",
    sessionKind: "guest",
    readOnly: true,
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(JWT_SECRET);

  const auth = await requireAuth(
    new Request("http://localhost/api/scan", {
      headers: { Authorization: `Bearer ${token}` },
    }),
  );

  expect(auth.errorResponse?.status).toBe(401);
});

test("router route definitions do not expose guest read-only policy", (): void => {
  const router = new Router();
  router.get("/probe", (): Response => Response.json({ ok: true }), true);

  const route = router.getRoutes().get("GET:/probe");
  expect(route).toBeDefined();
  expect(route).not.toHaveProperty("allowReadOnly");
});

test("self-host tenant lookup does not depend on a demo tenant column", async (): Promise<void> => {
  const queries: string[] = [];
  const database = {
    prepare: (query: string) => ({
      get: (): Promise<{ id: number }> => {
        queries.push(query);
        return Promise.resolve({ id: 7 });
      },
      run: (): Promise<{ changes: number }> => {
        queries.push(query);
        return Promise.resolve({ changes: 1 });
      },
    }),
  };

  const repository = new PostgresTenantRepository(database as never);
  const tenantId = await repository.getOrCreateSelfHostedTenant("Self-hosted");

  expect(tenantId).toBe(7);
  expect(queries.some((query) => query.includes("is_demo"))).toBe(false);
});
