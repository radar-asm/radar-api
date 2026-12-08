import { describe, expect, test } from "bun:test";
import { SignJWT } from "jose";
import { JWT_SECRET } from "../../src/auth";
import { AuthorizationCache } from "../../src/auth/authorizationCache";
import { Router } from "../../src/composition/router";

async function createToken(): Promise<string> {
  return new SignJWT({
    purpose: "session",
    userId: 17,
    tenantId: 4,
    role: "user",
    tenant_type: "company_internal",
    planTier: "premium",
    userStatus: "active",
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(JWT_SECRET);
}

function createRequest(path: string, token: string, method = "GET"): Request {
  return new Request(`http://localhost${path}`, {
    method,
    headers: { authorization: `Bearer ${token}` },
  });
}

describe("Router authorization", () => {
  test("allows viewer-only users through protected GET routes", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({
        userStatus: "active",
        memberships: [{ organizationId: 9, orgDomain: "example.test", grantedRole: "viewer" }],
      }),
    );
    const router = new Router(cache);
    router.get("/private", () => Response.json({ ok: true }), true);

    const response = await router.resolve(createRequest("/private", await createToken()));

    expect(response.status).toBe(200);
  });

  test("allows company-internal users with no organization membership on opted-in read routes", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({ userStatus: "active", memberships: [] }),
    );
    const router = new Router(cache);
    router.get("/bootstrap-read", () => Response.json({ ok: true }), true, false, {
      allowViewer: true,
    });

    const response = await router.resolve(createRequest("/bootstrap-read", await createToken()));

    expect(response.status).toBe(200);
  });

  test("allows an internal owner through the central authorization gate", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({
        userStatus: "active",
        memberships: [
          { organizationId: 9, orgDomain: "example.test", grantedRole: "internal_owner" },
        ],
      }),
    );
    const router = new Router(cache);
    router.get("/private", () => Response.json({ ok: true }), true);

    const response = await router.resolve(createRequest("/private", await createToken()));

    expect(response.status).toBe(200);
  });

  test("allows viewer-only users to attempt only explicitly opted-in bootstrap routes", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({
        userStatus: "active",
        memberships: [{ organizationId: 9, orgDomain: "example.test", grantedRole: "viewer" }],
      }),
    );
    const router = new Router(cache);
    router.post("/bootstrap", () => Response.json({ ok: true }), true, false, {
      allowViewer: true,
    });

    const response = await router.resolve(createRequest("/bootstrap", await createToken(), "POST"));

    expect(response.status).toBe(200);
  });

  test("does not let a banned-only user use the viewer bootstrap exception", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({
        userStatus: "active",
        memberships: [{ organizationId: 9, orgDomain: "example.test", grantedRole: "banned" }],
      }),
    );
    const router = new Router(cache);
    router.post("/bootstrap", () => Response.json({ ok: true }), true, false, {
      allowViewer: true,
    });

    const response = await router.resolve(createRequest("/bootstrap", await createToken(), "POST"));

    expect(response.status).toBe(401);
  });

  test("uses the current database status instead of the JWT status claim", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({
        userStatus: "suspended",
        memberships: [
          { organizationId: 9, orgDomain: "example.test", grantedRole: "internal_owner" },
        ],
      }),
    );
    const router = new Router(cache);
    router.get("/private", () => Response.json({ ok: true }), true);

    const response = await router.resolve(createRequest("/private", await createToken()));

    expect(response.status).toBe(401);
  });
});
