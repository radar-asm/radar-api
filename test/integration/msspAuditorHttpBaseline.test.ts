import { afterAll, beforeAll, expect, test } from "bun:test";
import { SignJWT } from "jose";
import { JWT_SECRET } from "../../src/auth";
import { authorizationCache, orgRepository } from "../../src/composition/container";
import { orchestratorRouter } from "../../src/composition/orchestrator";
import { db, initializeDatabase } from "../../infra/db";
import type { GrantedRole, TenantType } from "../../src/types";

type Fixture = {
  tenantId: number;
  userId: number;
  organizationId: number;
  tenantType: TenantType;
  role: GrantedRole;
  token: string;
};

const fixtures: Fixture[] = [];

function statusForRole(role: GrantedRole, activeStatus: number): number {
  return role === "banned" ? 401 : activeStatus;
}

function statusForOwner(role: GrantedRole, ownerStatus: number, otherStatus: number): number {
  if (role === "banned") return 401;
  return role === "internal_owner" ? ownerStatus : otherStatus;
}

function statusForTenant(
  role: GrantedRole,
  tenantType: TenantType,
  msspStatus: number,
  companyStatus: number,
): number {
  if (role === "banned") return 401;
  return tenantType === "mssp_auditor" ? msspStatus : companyStatus;
}
const router = orchestratorRouter();

async function createFixture(tenantType: TenantType, role: GrantedRole): Promise<Fixture> {
  const tenant = await db
    .prepare(
      "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, $2, 'premium') RETURNING id",
    )
    .get<{
      id: number;
    }>(`baseline-${tenantType}-${role}`, tenantType);
  if (!tenant) throw new Error("Fixture tenant insert returned no row");

  const user = await db
    .prepare(
      "INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES ($1, $2, 'baseline-hash', 'user', 'active') RETURNING id",
    )
    .get<{
      id: number;
    }>(tenant.id, `baseline-${tenantType}-${role}-${crypto.randomUUID()}@example.invalid`);
  if (!user) throw new Error("Fixture user insert returned no row");

  const domain = `baseline-${tenantType}-${role}.example.invalid`;
  const organizationId = await orgRepository.create(domain, domain, `baseline-token-${tenant.id}`);
  await db
    .prepare(
      "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, $4)",
    )
    .run(tenant.id, organizationId, user.id, role);

  authorizationCache.invalidateUser(user.id, tenant.id);
  const token = await new SignJWT({
    purpose: "session",
    userId: user.id,
    tenantId: tenant.id,
    role: "user",
    tenant_type: tenantType,
    planTier: "premium",
    userStatus: "active",
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(JWT_SECRET);

  const fixture = { tenantId: tenant.id, userId: user.id, organizationId, tenantType, role, token };
  fixtures.push(fixture);
  return fixture;
}

async function request(
  fixture: Fixture,
  method: string,
  path: string,
  body?: unknown,
): Promise<Response> {
  return router.resolve(
    new Request(`http://localhost${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${fixture.token}`,
        "X-Forwarded-For": `${fixture.tenantId}-${fixture.userId}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }),
  );
}

beforeAll(async (): Promise<void> => {
  await initializeDatabase();
  for (const tenantType of ["mssp_auditor", "company_internal"] as const) {
    for (const role of ["internal_owner", "external_auditor", "viewer", "banned"] as const) {
      await createFixture(tenantType, role);
    }
  }
});

afterAll(async (): Promise<void> => {
  for (const fixture of fixtures) {
    authorizationCache.invalidateUser(fixture.userId, fixture.tenantId);
    await db.prepare("DELETE FROM tenants WHERE id = $1").run(fixture.tenantId);
    await db.prepare("DELETE FROM organizations WHERE id = $1").run(fixture.organizationId);
  }
});

const endpointRequests = (
  fixture: Fixture,
): Array<{
  label: string;
  method: string;
  path: string;
  body?: unknown;
  expected: (tenantType: TenantType, role: GrantedRole) => number;
}> => {
  const owner = fixture.role === "internal_owner";
  const inventoryRole = owner || fixture.role === "external_auditor" || fixture.role === "viewer";
  const org = fixture.organizationId;
  return [
    {
      label: "GET /api/org/token",
      method: "GET",
      path: `/api/org/token?domain=baseline-${fixture.tenantType}-${fixture.role}.example.invalid`,
      expected: (tenant, role) => statusForTenant(role, tenant, 401, 200),
    },
    {
      label: "POST /api/org/validation invalid-domain",
      method: "POST",
      path: "/api/org/validation",
      body: { domain: "not a valid domain" },
      expected: (tenant, role) => statusForTenant(role, tenant, 403, 400),
    },
    {
      label: "POST /api/org invalid-body",
      method: "POST",
      path: "/api/org",
      body: {},
      expected: (_tenant, role) => statusForRole(role, 404),
    },
    {
      label: "GET /api/org/members",
      method: "GET",
      path: `/api/org/members?orgId=${org}`,
      expected: (_tenant, role) => statusForOwner(role, 200, 403),
    },
    {
      label: "POST /api/org/member/add invalid-body",
      method: "POST",
      path: "/api/org/member/add",
      body: { orgId: org },
      expected: (_tenant, role) => statusForOwner(role, 400, 403),
    },
    {
      label: "POST /api/org/member/update invalid-body",
      method: "POST",
      path: "/api/org/member/update",
      body: { orgId: org },
      expected: (_tenant, role) => statusForOwner(role, 400, 403),
    },
    {
      label: "GET /api/org/cve-inventory invalid-query",
      method: "GET",
      path: `/api/org/cve-inventory?orgId=${org}&page=0`,
      expected: (_tenant, role) => statusForRole(role, inventoryRole ? 400 : 403),
    },
    {
      label: "GET /api/user",
      method: "GET",
      path: "/api/user",
      expected: (_tenant, role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/my-organizations",
      method: "GET",
      path: "/api/my-organizations",
      expected: (_tenant, role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/events (access only)",
      method: "GET",
      path: "/api/events",
      expected: (_tenant, role) => statusForRole(role, 200),
    },
    {
      label: "POST /api/scan invalid-body (must not start scan)",
      method: "POST",
      path: "/api/scan",
      body: {},
      expected: (_tenant, role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/current-active",
      method: "GET",
      path: "/api/scan/current-active",
      expected: (_tenant, role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/scan/last",
      method: "GET",
      path: "/api/scan/last",
      expected: (_tenant, role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/scans/my-organizations",
      method: "GET",
      path: "/api/scans/my-organizations",
      expected: (_tenant, role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/scan/host missing scanId",
      method: "GET",
      path: "/api/scan/host",
      expected: (_tenant, role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/ips missing scanId",
      method: "GET",
      path: "/api/scan/ips",
      expected: (_tenant, role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/ip/hosts missing inputs",
      method: "GET",
      path: "/api/scan/ip/hosts",
      expected: (_tenant, role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/report missing scanId",
      method: "GET",
      path: "/api/scan/report",
      expected: (_tenant, role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan non-existent scan",
      method: "GET",
      path: "/api/scan?scanId=2147483000",
      expected: (_tenant, role) => statusForRole(role, 404),
    },
    {
      label: "GET /api/delta/historic invalid-query",
      method: "GET",
      path: "/api/delta/historic",
      expected: (_tenant, role) => statusForRole(role, 400),
    },
    {
      label: "POST /api/delta invalid-query",
      method: "POST",
      path: "/api/delta",
      body: {},
      expected: (_tenant, role) => statusForRole(role, 400),
    },
  ];
};

test("HTTP baseline: each tenant type and organization role is exercised endpoint-by-endpoint", async (): Promise<void> => {
  expect(fixtures).toHaveLength(8);
  const mismatches: Array<{
    tenantType: TenantType;
    role: GrantedRole;
    endpoint: string;
    expected: number;
    actual: number;
  }> = [];
  for (const fixture of fixtures) {
    for (const endpoint of endpointRequests(fixture)) {
      const response = await request(fixture, endpoint.method, endpoint.path, endpoint.body);
      const expectedStatus = endpoint.expected(fixture.tenantType, fixture.role);
      if (response.status !== expectedStatus) {
        mismatches.push({
          tenantType: fixture.tenantType,
          role: fixture.role,
          endpoint: endpoint.label,
          expected: expectedStatus,
          actual: response.status,
        });
      }
      const contentType = response.headers.get("Content-Type") ?? "";
      if (contentType.includes("application/json")) {
        const body = await response.json();
        if (endpoint.label === "GET /api/scan/current-active") {
          expect(body).toEqual({ success: true, data: null });
        } else if (endpoint.label === "GET /api/scan/last") {
          expect(body).toBeNull();
        } else {
          expect(body).not.toBeNull();
          expect(typeof body).toBe("object");
        }
      } else {
        await response.body?.cancel();
      }
      if (endpoint.label.includes("POST /api/scan invalid-body")) {
        const scanCount = await db
          .prepare("SELECT COUNT(*)::int AS total FROM scans WHERE tenant_id = $1 AND user_id = $2")
          .get<{ total: number }>(fixture.tenantId, fixture.userId);
        expect(scanCount?.total).toBe(0);
      }
    }
  }
  expect(mismatches).toEqual([]);
});

test("business-rule regression guard: banned membership never receives app access", async (): Promise<void> => {
  const bannedFixtures = fixtures.filter((fixture) => fixture.role === "banned");
  expect(bannedFixtures).toHaveLength(2);
  for (const fixture of bannedFixtures) {
    const response = await request(fixture, "GET", "/api/user");
    expect(response.status).toBe(401);
    const body = await response.json();
    expect(body).toEqual({
      error: "No autorizado",
      message: "El usuario no tiene permisos de acceso.",
    });
  }
});
