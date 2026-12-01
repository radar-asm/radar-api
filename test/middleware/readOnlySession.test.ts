import { describe, expect, test } from "bun:test";
import { SignJWT } from "jose";
import { requireAuth } from "../../middlewares/permision";
import { JWT_SECRET } from "../../src/auth";
import { READ_ONLY_SAFE, Router } from "../../src/composition/router";

const baseClaims = {
  purpose: "session",
  userId: 10,
  tenantId: 1,
  role: "user",
  tenant_type: "company_internal",
  planTier: "premium",
  userStatus: "active",
};

async function sign(
  claims: Record<string, unknown>,
  expiresAt: number | string = "1h",
): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(expiresAt)
    .sign(JWT_SECRET);
}

function request(token: string, path = "/x", method = "GET"): Request {
  return new Request(`https://api.radar.test${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}` },
  });
}

describe("requireAuth: read-only session claims", () => {
  test("a guest token yields a read-only context", async () => {
    const token = await sign({ ...baseClaims, sessionKind: "guest", readOnly: true });
    const auth = await requireAuth(request(token));
    expect(auth.errorResponse).toBeUndefined();
    expect(auth.context?.readOnly).toBe(true);
  });

  test("a regular token yields a full-access context", async () => {
    const auth = await requireAuth(request(await sign(baseClaims)));
    expect(auth.context?.readOnly).toBe(false);
  });

  test("a guest token that is not read-only is rejected", async () => {
    for (const readOnly of [false, undefined, "true"]) {
      const token = await sign({ ...baseClaims, sessionKind: "guest", readOnly });
      const auth = await requireAuth(request(token));
      expect(auth.errorResponse?.status).toBe(401);
    }
  });

  test("an unknown session kind is rejected", async () => {
    const token = await sign({ ...baseClaims, sessionKind: "admin", readOnly: true });
    expect((await requireAuth(request(token))).errorResponse?.status).toBe(401);
  });

  test("an expired guest token is rejected", async () => {
    const expiredAt = Math.floor(Date.now() / 1000) - 1;
    const token = await sign({ ...baseClaims, sessionKind: "guest", readOnly: true }, expiredAt);
    const auth = await requireAuth(request(token));
    expect(auth.errorResponse?.status).toBe(401);
  });
});

describe("Router: read-only enforcement", () => {
  function buildRouter(calls: string[]): Router {
    const router = new Router();
    const handler = (name: string) => (): Response => {
      calls.push(name);
      return Response.json({ ok: true });
    };
    router.get("/read", handler("read"), true, false, READ_ONLY_SAFE);
    router.get("/read-unmarked", handler("read-unmarked"), true);
    router.post("/write", handler("write"), true);
    router.post("/public", handler("public"));
    return router;
  }

  test("denies a guest every authenticated route that did not opt in, before the handler runs", async () => {
    const calls: string[] = [];
    const router = buildRouter(calls);
    const token = await sign({ ...baseClaims, sessionKind: "guest", readOnly: true });

    for (const [path, method] of [
      ["/write", "POST"],
      ["/read-unmarked", "GET"],
    ] as const) {
      const response = await router.resolve(request(token, path, method));
      expect(response.status).toBe(403);
      expect(((await response.json()) as { error: string }).error).toBe("READ_ONLY_SESSION");
    }
    expect(calls).toEqual([]);
  });

  test("lets a guest reach routes marked read-only safe", async () => {
    const calls: string[] = [];
    const token = await sign({ ...baseClaims, sessionKind: "guest", readOnly: true });
    const response = await buildRouter(calls).resolve(request(token, "/read"));
    expect(response.status).toBe(200);
    expect(calls).toEqual(["read"]);
  });

  test("does not restrict regular sessions", async () => {
    const calls: string[] = [];
    const router = buildRouter(calls);
    const token = await sign(baseClaims);
    expect((await router.resolve(request(token, "/write", "POST"))).status).toBe(200);
    expect((await router.resolve(request(token, "/read-unmarked"))).status).toBe(200);
    expect(calls).toEqual(["write", "read-unmarked"]);
  });
});
