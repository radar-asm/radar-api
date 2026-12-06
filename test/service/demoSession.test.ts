import { describe, expect, test } from "bun:test";
import { decodeJwt } from "jose";
import { requireAuth } from "../../middlewares/permision";
import { DemoController } from "../../src/demo/controller";
import type { DemoMembershipRow, DemoRepository, DemoUserRow } from "../../src/demo/repository";
import { GUEST_SESSION_RATE_LIMITS, createDemoRouter } from "../../src/demo/routes";
import { DemoSessionService } from "../../src/demo/service";

const demoUser: DemoUserRow = {
  userId: 77,
  email: "guest@radar-demo.example",
  role: "user",
  userStatus: "active",
  tenantId: 5,
  tenantType: "company_internal",
  planTier: "premium",
};
const demoMembership: DemoMembershipRow = {
  organizationId: 9,
  rootDomain: "radar-demo.example",
  grantedRole: "viewer",
  sharedWithNonDemoTenant: false,
};

function fakeRepository(
  users: DemoUserRow[] = [demoUser],
  memberships: DemoMembershipRow[] = [demoMembership],
): DemoRepository & { userLookups: number } {
  const repository = {
    userLookups: 0,
    findDemoUsers: (): Promise<DemoUserRow[]> => {
      repository.userLookups += 1;
      return Promise.resolve(users);
    },
    findMemberships: (): Promise<DemoMembershipRow[]> => Promise.resolve(memberships),
  };
  return repository;
}

async function expectUnavailable(service: DemoSessionService): Promise<void> {
  const error = await service.issueGuestSession().then(
    () => null,
    (caught: unknown) => caught as { code?: string; statusCode?: number },
  );
  expect(error?.code).toBe("DEMO_UNAVAILABLE");
  expect(error?.statusCode).toBe(503);
}

describe("DemoSessionService", () => {
  test("issues a short-lived, read-only session bound to the demo identity", async () => {
    const service = new DemoSessionService(fakeRepository(), { sessionSeconds: 600 });
    const session = await service.issueGuestSession();
    const claims = decodeJwt(session.token);

    expect(session.expiresIn).toBe(600);
    expect(claims.exp! - claims.iat!).toBe(600);
    expect(claims).toMatchObject({
      userId: 77,
      tenantId: 5,
      purpose: "session",
      sessionKind: "guest",
      readOnly: true,
      planTier: "premium",
    });
    expect(session.identity.organizationId).toBe(9);

    const auth = await requireAuth(
      new Request("https://api.radar.test/x", {
        headers: { Authorization: `Bearer ${session.token}` },
      }),
    );
    expect(auth.context?.readOnly).toBe(true);
  });

  test("gives every session a distinct token id", async () => {
    const service = new DemoSessionService(fakeRepository());
    const first = decodeJwt((await service.issueGuestSession()).token);
    const second = decodeJwt((await service.issueGuestSession()).token);
    expect(first.jti).toBeString();
    expect(first.jti).not.toBe(second.jti);
  });

  test("caches the identity lookup", async () => {
    let now = 1_000_000;
    const repository = fakeRepository();
    const service = new DemoSessionService(repository, {
      identityCacheMs: 60_000,
      now: () => now,
    });
    await service.issueGuestSession();
    await service.issueGuestSession();
    expect(repository.userLookups).toBe(1);
    now += 60_001;
    await service.issueGuestSession();
    expect(repository.userLookups).toBe(2);
  });

  describe("fails closed when the demo identity is not isolated", () => {
    const cases: Array<[string, DemoUserRow[], DemoMembershipRow[]]> = [
      ["no demo user", [], [demoMembership]],
      ["more than one demo user", [demoUser, { ...demoUser, userId: 78 }], [demoMembership]],
      ["a platform admin", [{ ...demoUser, role: "platform_admin" }], [demoMembership]],
      ["a suspended user", [{ ...demoUser, userStatus: "suspended" }], [demoMembership]],
      ["no organization", [demoUser], []],
      [
        "two organizations",
        [demoUser],
        [demoMembership, { ...demoMembership, organizationId: 10 }],
      ],
      ["an owner membership", [demoUser], [{ ...demoMembership, grantedRole: "internal_owner" }]],
      [
        "an organization shared with a real tenant",
        [demoUser],
        [{ ...demoMembership, sharedWithNonDemoTenant: true }],
      ],
    ];
    for (const [name, users, memberships] of cases) {
      test(name, async () => {
        await expectUnavailable(new DemoSessionService(fakeRepository(users, memberships)));
      });
    }
  });
});

describe("POST /api/auth/guest", () => {
  const guestRequest = (ip: string): Request =>
    new Request("https://api.radar.test/api/auth/guest", {
      method: "POST",
      headers: { "x-forwarded-for": ip },
    });

  test("returns 404 while guest access is disabled", async () => {
    const controller = new DemoController(new DemoSessionService(fakeRepository()), () => false);
    const response = await createDemoRouter(controller).resolve(guestRequest("10.0.0.1"));
    expect(response.status).toBe(404);
  });

  test("returns a bearer session without credentials and disables caching", async () => {
    const controller = new DemoController(new DemoSessionService(fakeRepository()), () => true);
    const response = await createDemoRouter(controller).resolve(guestRequest("10.0.0.1"));
    const body = (await response.json()) as Record<string, unknown>;

    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(body).toMatchObject({
      status: "success",
      tokenType: "Bearer",
      sessionKind: "guest",
      readOnly: true,
      organizationId: 9,
      user: { email: "guest@radar-demo.example", role: "user", tenant_type: "company_internal" },
    });
    expect(body.token).toBeString();
    expect(JSON.stringify(body)).not.toContain("password");
  });

  test("returns 503 when the demo workspace is not provisioned", async () => {
    const controller = new DemoController(new DemoSessionService(fakeRepository([])), () => true);
    const response = await createDemoRouter(controller).resolve(guestRequest("10.0.0.1"));
    expect(response.status).toBe(503);
  });

  describe("rate limiting", () => {
    const enabledController = (): DemoController =>
      new DemoController(new DemoSessionService(fakeRepository()), () => true);

    test("limits sessions per client", async () => {
      const router = createDemoRouter(enabledController());
      const { max } = GUEST_SESSION_RATE_LIMITS.perClient;
      for (let index = 0; index < max; index += 1) {
        expect((await router.resolve(guestRequest("10.1.1.1"))).status).toBe(200);
      }
      const limited = await router.resolve(guestRequest("10.1.1.1"));
      expect(limited.status).toBe(429);
      expect(limited.headers.get("Retry-After")).toBeTruthy();
      expect((await router.resolve(guestRequest("10.1.1.2"))).status).toBe(200);
    });

    test("caps sessions globally across clients", async () => {
      const router = createDemoRouter(enabledController());
      const { max } = GUEST_SESSION_RATE_LIMITS.global;
      for (let index = 0; index < max; index += 1) {
        expect(
          (await router.resolve(guestRequest(`10.2.${index >> 8}.${index & 255}`))).status,
        ).toBe(200);
      }
      expect((await router.resolve(guestRequest("10.3.0.1"))).status).toBe(429);
    });
  });
});
