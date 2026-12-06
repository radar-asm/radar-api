import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SignJWT } from "jose";
import { db, initializeDatabase } from "../../infra/db";
import { DEMO_ROOT_DOMAIN, seedDemo } from "../../scripts/seed-demo";
import { JWT_SECRET } from "../../src/auth";
import { orchestratorRouter } from "../../src/composition/orchestrator";

/**
 * Integration tests for guest (demo) sessions against the real router and PostgreSQL.
 * Requires DATABASE_URL, like the other PostgreSQL-backed suites.
 */

// Every authenticated route a guest may call. Adding a route here is a security decision:
// it must only read data scoped to the caller.
const GUEST_READABLE_ROUTES = [
  "GET:/api/delta/historic",
  "GET:/api/events",
  "GET:/api/my-organizations",
  "GET:/api/org/cve-inventory",
  "GET:/api/scan",
  "GET:/api/scan/current-active",
  "GET:/api/scan/host",
  "GET:/api/scan/ip/hosts",
  "GET:/api/scan/ips",
  "GET:/api/scan/last",
  "GET:/api/scan/report",
  "GET:/api/scans/my-organizations",
  "POST:/api/delta",
].sort();

const API = "https://api.radar.test";
let router: ReturnType<typeof orchestratorRouter>;
let guestIp = 0;

function call(
  path: string,
  init: { method?: string; token?: string; body?: unknown } = {},
): Promise<Response> {
  const headers: Record<string, string> = { "x-forwarded-for": `198.18.0.${++guestIp}` };
  if (init.token) headers.Authorization = `Bearer ${init.token}`;
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  return router.resolve(
    new Request(`${API}${path}`, {
      method: init.method ?? "GET",
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    }),
  );
}

async function issueGuestToken(): Promise<{ token: string; organizationId: number }> {
  const response = await call("/api/auth/guest", { method: "POST" });
  expect(response.status).toBe(200);
  return (await response.json()) as { token: string; organizationId: number };
}

let customer: { orgId: number; scanId: number; targetId: number; domain: string };

beforeAll(async () => {
  process.env.DEMO_GUEST_ENABLED = "true";
  await initializeDatabase();
  await seedDemo();
  router = orchestratorRouter();

  // A real customer tenant the guest must never see.
  const suffix = crypto.randomUUID().slice(0, 8);
  const domain = `customer-${suffix}.test`;
  const tenant = await db
    .prepare("INSERT INTO tenants (name, plan_tier) VALUES ($1, 'premium') RETURNING id")
    .get<{ id: number }>(`Customer ${suffix}`);
  const user = await db
    .prepare(
      `INSERT INTO users (tenant_id, email, password_hash, status)
       VALUES ($1, $2, 'x', 'active') RETURNING id`,
    )
    .get<{ id: number }>(tenant!.id, `owner@${domain}`);
  const org = await db
    .prepare(
      "INSERT INTO organizations (name, root_domain, verified) VALUES ($1, $2, 1) RETURNING id",
    )
    .get<{ id: number }>(`Customer ${suffix}`, domain);
  await db
    .prepare(
      `INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role)
       VALUES ($1, $2, $3, 'internal_owner')`,
    )
    .run(tenant!.id, org!.id, user!.id);
  const scan = await db
    .prepare(
      `INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root)
       VALUES ($1, $2, $3, 'completed', $4) RETURNING id`,
    )
    .get<{ id: number }>(tenant!.id, user!.id, org!.id, domain);
  const target = await db
    .prepare("INSERT INTO targets (scan_id, host) VALUES ($1, $2) RETURNING id")
    .get<{ id: number }>(scan!.id, `secret.${domain}`);
  customer = { orgId: org!.id, scanId: scan!.id, targetId: target!.id, domain };
});

afterAll(async () => {
  delete process.env.DEMO_GUEST_ENABLED;
  await db.close();
});

describe("guest session route policy", () => {
  test("only the reviewed read routes are open to guests", () => {
    const open = [...router.getRoutes()]
      .filter(([, route]) => route.requiresAuth && route.allowReadOnly)
      .map(([key]) => key)
      .sort();
    expect(open).toEqual(GUEST_READABLE_ROUTES);
  });

  test("every other authenticated route rejects a guest before its handler runs", async () => {
    const { token } = await issueGuestToken();
    const denied = [...router.getRoutes()].filter(
      ([, route]) => (route.requiresAuth || route.requiresPremium) && !route.allowReadOnly,
    );
    expect(denied.length).toBeGreaterThan(0);

    for (const [key] of denied) {
      const separator = key.indexOf(":");
      const method = key.slice(0, separator);
      const path = key.slice(separator + 1);
      const response = await call(path, {
        method,
        token,
        ...(method === "POST" ? { body: { orgId: customer.orgId } } : {}),
      });
      expect({ key, status: response.status }).toEqual({ key, status: 403 });
      expect(((await response.json()) as { error: string }).error).toBe("READ_ONLY_SESSION");
    }
  });

  test("an expired guest token is rejected on read routes", async () => {
    const issuedAt = Math.floor(Date.now() / 1000) - 3600;
    const expired = await new SignJWT({
      userId: 1,
      tenantId: 1,
      email: `guest@${DEMO_ROOT_DOMAIN}`,
      role: "user",
      tenant_type: "company_internal",
      planTier: "premium",
      userStatus: "active",
      purpose: "session",
      sessionKind: "guest",
      readOnly: true,
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + 900)
      .sign(JWT_SECRET);
    expect((await call("/api/my-organizations", { token: expired })).status).toBe(401);
  });
});

describe("guest session against the seeded demo tenant", () => {
  test("lands on the demo organization with historical comparison available", async () => {
    const { token, organizationId } = await issueGuestToken();

    const organizations = (await (await call("/api/my-organizations", { token })).json()) as {
      data: Array<{ organization_id: number; root_domain: string; last_scan_id: number | null }>;
    };
    expect(organizations.data).toHaveLength(1);
    expect(organizations.data[0]).toMatchObject({
      organization_id: organizationId,
      root_domain: DEMO_ROOT_DOMAIN,
    });

    const history = (await (
      await call(`/api/delta/historic?domain=${DEMO_ROOT_DOMAIN}`, { token })
    ).json()) as { data: Array<{ id: number; added: number; removed: number; mutated: number }> };
    expect(history.data.length).toBeGreaterThanOrEqual(3);
    const comparisons = history.data.slice(0, -1);
    expect(comparisons.every((scan) => scan.added + scan.removed + scan.mutated > 0)).toBe(true);
    expect(comparisons.some((scan) => scan.removed > 0)).toBe(true);
    expect(comparisons.some((scan) => scan.mutated > 0)).toBe(true);

    const latest = organizations.data[0]!.last_scan_id!;
    const changes = await call("/api/delta", {
      method: "POST",
      token,
      body: { currentScanId: latest },
    });
    expect(changes.status).toBe(200);
    expect(((await changes.json()) as { data: unknown[] }).data.length).toBeGreaterThan(0);

    expect((await call(`/api/scan?scanId=${latest}`, { token })).status).toBe(200);
    expect((await call(`/api/org/cve-inventory?orgId=${organizationId}`, { token })).status).toBe(
      200,
    );
  });

  test("cannot read another tenant's organization, scans or hosts", async () => {
    const { token } = await issueGuestToken();

    expect((await call(`/api/scan?scanId=${customer.scanId}`, { token })).status).toBe(404);
    expect((await call(`/api/org/cve-inventory?orgId=${customer.orgId}`, { token })).status).toBe(
      403,
    );
    expect(
      (
        await call("/api/delta", {
          method: "POST",
          token,
          body: { currentScanId: customer.scanId },
        })
      ).status,
    ).toBe(404);

    const history = (await (
      await call(`/api/delta/historic?domain=${customer.domain}`, { token })
    ).json()) as { data: unknown[] };
    expect(history.data).toEqual([]);

    const host = (await (
      await call(`/api/scan/host?scanId=${customer.targetId}`, { token })
    ).json()) as { data: unknown };
    expect(host.data).toBeNull();

    const last = await call(`/api/scan/last?target=${customer.domain}`, { token });
    expect(JSON.stringify(await last.json())).not.toContain(customer.domain);
  });

  test("the demo identity cannot sign in with a password", async () => {
    const response = await call("/api/user/login", {
      method: "POST",
      body: { email: `guest@${DEMO_ROOT_DOMAIN}`, password: "anything-at-all" },
    });
    expect(response.status).toBe(400);
  });

  test("nobody can sign up into the demo organization's domain", async () => {
    const response = await call("/api/user/signup", {
      method: "POST",
      body: {
        email: `intruder-${crypto.randomUUID().slice(0, 8)}@${DEMO_ROOT_DOMAIN}`,
        password: "long-enough-password",
        tenantType: "company_internal",
      },
    });
    expect(response.status).toBe(400);
  });
});
