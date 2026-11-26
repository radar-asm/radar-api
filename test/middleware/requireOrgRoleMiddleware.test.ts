import { describe, expect, mock, test } from "bun:test";
import { requireOrgRole } from "../../middlewares/orgrole";
import type { AuthContext, GrantedRole } from "../../src/types";

describe("Middleware: requireOrgRole", () => {
  const fakeOrgRepo = {
    getMemberRole: mock(
      (
        userId: number,
        orgId: number,
      ): Promise<{
        grantedRole: GrantedRole;
        orgDomain: string;
        organizationId: number;
      } | null> => {
        if (userId === 10 && orgId === 100) {
          return Promise.resolve({
            grantedRole: "internal_owner",
            orgDomain: "corp.com",
            organizationId: 100,
          });
        }
        if (userId === 10 && orgId === 200) {
          return Promise.resolve({
            grantedRole: "viewer",
            orgDomain: "corp.com",
            organizationId: 200,
          });
        }
        if (userId === 10 && orgId === 300) {
          return Promise.resolve({
            grantedRole: "banned",
            orgDomain: "corp.com",
            organizationId: 300,
          });
        }
        return Promise.resolve(null);
      },
    ),
  };

  const checkOwnerRole = requireOrgRole(["internal_owner"], fakeOrgRepo);

  test("Debe retornar HTTP 401 si no hay contexto de autenticación o userId", async () => {
    const req = new Request("https://api.radar.com/scan?orgId=100");
    const result = await checkOwnerRole(req, undefined);

    expect(result.errorResponse).toBeDefined();
    expect(result.errorResponse?.status).toBe(401);
  });

  test("Debe retornar HTTP 400 si orgId es inválido, menor o igual a 0 o NaN", async () => {
    const req = new Request("https://api.radar.com/scan?orgId=-10");
    const context: AuthContext = { userId: 10, tenantId: 1 };

    const result = await checkOwnerRole(req, context);

    expect(result.errorResponse).toBeDefined();
    expect(result.errorResponse?.status).toBe(400);
  });

  test("Debe resolver la precedencia de orgId (Header > Body > Query Param)", async () => {
    // Definimos query orgId=100 (dueño), pero header x-org-id=200 (viewer, no permitido para owner)
    const req = new Request("https://api.radar.com/scan?orgId=100", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-org-id": "200",
      },
      body: JSON.stringify({ orgId: 100 }),
    });

    const context: AuthContext = { userId: 10, tenantId: 1 };
    const result = await checkOwnerRole(req, context);

    // Debe fallar con 403 porque el header sobreescribe a 200 (rol viewer)
    expect(result.errorResponse).toBeDefined();
    expect(result.errorResponse?.status).toBe(403);
  });

  test("Debe retornar HTTP 403 si el usuario está marcado como 'banned'", async () => {
    const req = new Request("https://api.radar.com/scan?orgId=300");
    const context: AuthContext = { userId: 10, tenantId: 1 };

    const result = await checkOwnerRole(req, context);

    expect(result.errorResponse).toBeDefined();
    expect(result.errorResponse?.status).toBe(403);
  });

  test("Debe autorizar y enriquecer el nuevo contexto si el rol está permitido", async () => {
    const req = new Request("https://api.radar.com/scan?orgId=100");
    const context: AuthContext = { userId: 10, tenantId: 1 };

    const result = await checkOwnerRole(req, context);

    expect(result.errorResponse).toBeUndefined();
    expect(result.newContext).toBeDefined();
    expect(result.newContext?.orgId).toBe(100);
    expect(result.newContext?.orgRole).toBe("internal_owner");
    expect(result.newContext?.orgDomain).toBe("corp.com");
  });
});
