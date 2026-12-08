import { afterAll, beforeAll, expect, test } from "bun:test";
import { SignJWT } from "jose";
import { db, initializeDatabase } from "../../infra/db";
import { DatabaseMigrator } from "../../infra/migration";
import { JWT_SECRET } from "../../src/auth";
import { authorizationCache, orgRepository } from "../../src/composition/container";
import { orchestratorRouter } from "../../src/composition/orchestrator";
import type { GrantedRole } from "../../src/types";

type SourceTenantType = "company_internal" | "mssp_auditor";

type Fixture = {
  tenantId: number;
  userId: number;
  organizationId: number;
  domain: string;
  sourceTenantType: SourceTenantType;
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

const router = orchestratorRouter();

async function createFixture(
  sourceTenantType: SourceTenantType,
  role: GrantedRole,
): Promise<Fixture> {
  const tenant = await db
    .prepare(
      "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, $2, 'premium') RETURNING id",
    )
    .get<{
      id: number;
    }>(`baseline-${sourceTenantType}-${role}`, sourceTenantType);
  if (!tenant) throw new Error("Fixture tenant insert returned no row");

  const user = await db
    .prepare(
      "INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES ($1, $2, 'baseline-hash', 'user', 'active') RETURNING id",
    )
    .get<{
      id: number;
    }>(tenant.id, `baseline-${sourceTenantType}-${role}-${crypto.randomUUID()}@example.invalid`);
  if (!user) throw new Error("Fixture user insert returned no row");

  const domain = `baseline-${sourceTenantType}-${role}.example.invalid`;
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
    planTier: "premium",
    userStatus: "active",
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(JWT_SECRET);

  const fixture = {
    tenantId: tenant.id,
    userId: user.id,
    organizationId,
    domain,
    sourceTenantType,
    role,
    token,
  };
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

  await db.prepare("DELETE FROM organizations WHERE root_domain LIKE 'baseline-%'").run();
  await db.prepare("DELETE FROM tenants WHERE name LIKE 'baseline-%'").run();

  for (const sourceTenantType of ["mssp_auditor", "company_internal"] as const) {
    for (const role of ["internal_owner", "external_auditor", "viewer", "banned"] as const) {
      await createFixture(sourceTenantType, role);
    }
  }

  await new DatabaseMigrator(db).runAll();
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
  expected: (role: GrantedRole) => number;
}> => {
  const owner = fixture.role === "internal_owner";
  const inventoryRole = owner || fixture.role === "external_auditor" || fixture.role === "viewer";
  const org = fixture.organizationId;
  return [
    {
      label: "GET /api/org/token",
      method: "GET",
      path: `/api/org/token?domain=${fixture.domain}`,
      expected: () => 404,
    },
    {
      label: "POST /api/org/validation invalid-domain",
      method: "POST",
      path: "/api/org/validation",
      body: { domain: "not a valid domain" },
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "POST /api/org invalid-body",
      method: "POST",
      path: "/api/org",
      body: {},
      expected: (role) => statusForRole(role, 404),
    },
    {
      label: "GET /api/org/members",
      method: "GET",
      path: `/api/org/members?orgId=${org}`,
      expected: (role) => statusForOwner(role, 200, 403),
    },
    {
      label: "POST /api/org/member/add invalid-body",
      method: "POST",
      path: "/api/org/member/add",
      body: { orgId: org },
      expected: (role) => statusForOwner(role, 400, 403),
    },
    {
      label: "POST /api/org/member/update invalid-body",
      method: "POST",
      path: "/api/org/member/update",
      body: { orgId: org },
      expected: (role) => statusForOwner(role, 400, 403),
    },
    {
      label: "GET /api/org/cve-inventory invalid-query",
      method: "GET",
      path: `/api/org/cve-inventory?orgId=${org}&page=0`,
      expected: (role) => statusForRole(role, inventoryRole ? 400 : 403),
    },
    {
      label: "GET /api/user",
      method: "GET",
      path: "/api/user",
      expected: (role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/my-organizations",
      method: "GET",
      path: "/api/my-organizations",
      expected: (role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/events (access only)",
      method: "GET",
      path: "/api/events",
      expected: (role) => statusForRole(role, 200),
    },
    {
      label: "POST /api/scan invalid-body (must not start scan)",
      method: "POST",
      path: "/api/scan",
      body: {},
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/current-active",
      method: "GET",
      path: "/api/scan/current-active",
      expected: (role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/scan/last",
      method: "GET",
      path: "/api/scan/last",
      expected: (role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/scans/my-organizations",
      method: "GET",
      path: "/api/scans/my-organizations",
      expected: (role) => statusForRole(role, 200),
    },
    {
      label: "GET /api/scan/host missing scanId",
      method: "GET",
      path: "/api/scan/host",
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/ips missing scanId",
      method: "GET",
      path: "/api/scan/ips",
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/ip/hosts missing inputs",
      method: "GET",
      path: "/api/scan/ip/hosts",
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan/report missing scanId",
      method: "GET",
      path: "/api/scan/report",
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "GET /api/scan non-existent scan",
      method: "GET",
      path: "/api/scan?scanId=2147483000",
      expected: (role) => statusForRole(role, 404),
    },
    {
      label: "GET /api/delta/historic invalid-query",
      method: "GET",
      path: "/api/delta/historic",
      expected: (role) => statusForRole(role, 400),
    },
    {
      label: "POST /api/delta invalid-query",
      method: "POST",
      path: "/api/delta",
      body: {},
      expected: (role) => statusForRole(role, 400),
    },
  ];
};

test("HTTP baseline: migrated tenant origins and organization roles are exercised endpoint-by-endpoint", async (): Promise<void> => {
  expect(fixtures).toHaveLength(8);
  const mismatches: Array<{
    sourceTenantType: SourceTenantType;
    role: GrantedRole;
    endpoint: string;
    expected: number;
    actual: number;
  }> = [];
  for (const fixture of fixtures) {
    for (const endpoint of endpointRequests(fixture)) {
      const response = await request(fixture, endpoint.method, endpoint.path, endpoint.body);
      const expectedStatus = endpoint.expected(fixture.role);
      if (response.status !== expectedStatus) {
        mismatches.push({
          sourceTenantType: fixture.sourceTenantType,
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

test("disabled organization token route returns 404 without authentication", async (): Promise<void> => {
  const response = await router.resolve(
    new Request("http://localhost/api/org/token?domain=example.com"),
  );

  expect(response.status).toBe(404);
  expect(await response.text()).toBe("Not Found");
});

test("organization validation claims the first owner without a verification token", async (): Promise<void> => {
  const viewerFixtures = fixtures.filter((fixture) => fixture.role === "viewer");
  expect(viewerFixtures).toHaveLength(2);

  for (const fixture of viewerFixtures) {
    const domain = `claim-${crypto.randomUUID().replaceAll("-", "")}.com`;
    try {
      const response = await request(fixture, "POST", "/api/org/validation", { domain });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({
        message: "The organization was validated",
        domain,
      });

      const organization = await db
        .prepare(
          "SELECT id, verified, verification_token FROM organizations WHERE root_domain = $1",
        )
        .get<{ id: number; verified: number; verification_token: string | null }>(domain);
      expect(organization).toBeDefined();
      expect(organization?.verified).toBe(1);
      expect(organization?.verification_token).toBeNull();

      const membership = await db
        .prepare(
          "SELECT granted_role FROM tenant_organizations WHERE tenant_id = $1 AND organization_id = $2 AND user_id = $3",
        )
        .get<{ granted_role: string }>(fixture.tenantId, organization?.id, fixture.userId);
      expect(membership?.granted_role).toBe("internal_owner");
    } finally {
      await db.prepare("DELETE FROM organizations WHERE root_domain = $1").run(domain);
    }
  }
});

test("legacy MSSP tenant rows migrate without losing users or memberships", async (): Promise<void> => {
  const legacyFixtures = fixtures.filter((fixture) => fixture.sourceTenantType === "mssp_auditor");
  expect(legacyFixtures).toHaveLength(4);

  for (const fixture of legacyFixtures) {
    const tenant = await db
      .prepare("SELECT tenant_type FROM tenants WHERE id = $1")
      .get<{ tenant_type: string }>(fixture.tenantId);
    expect(tenant?.tenant_type).toBe("company_internal");

    const user = await db
      .prepare("SELECT tenant_id FROM users WHERE id = $1")
      .get<{ tenant_id: number }>(fixture.userId);
    expect(user?.tenant_id).toBe(fixture.tenantId);

    const membership = await db
      .prepare(
        "SELECT granted_role FROM tenant_organizations WHERE tenant_id = $1 AND organization_id = $2 AND user_id = $3",
      )
      .get<{ granted_role: string }>(fixture.tenantId, fixture.organizationId, fixture.userId);
    expect(membership?.granted_role).toBe(fixture.role);
  }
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
