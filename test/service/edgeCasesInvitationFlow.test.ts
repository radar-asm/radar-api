import { expect, test } from "bun:test";
import { OrganizationController } from "../../src/organizations/controller";
import { OrganizationService } from "../../src/organizations/service";
import { UserService } from "../../src/users/service";
import { requireOrgRole } from "../../middlewares/orgrole";

type FakeOrgRepository = {
  getMemberRole(userId: number, orgId: number): Promise<{ grantedRole: "viewer" | "internal_owner"; orgDomain: string; organizationId: number } | null>;
};

function jsonRequest(body: object, url = "http://localhost/api/org/invite") {
  return new Request(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

function getRequest(url: string) {
  return new Request(url, { method: "GET" });
}

test("Edge case: unauthenticated operations return 401", async () => {
  const controller = new OrganizationController({} as OrganizationService, {} as UserService);

  const inviteResponse = await controller.inviteMember(jsonRequest({ email: "user_B@test.com", orgId: 1, role: "viewer" }), undefined);
  expect(inviteResponse.status).toBe(401);

  const listResponse = await controller.listInvites(getRequest("http://localhost/api/org/invite/list?orgId=1"), undefined);
  expect(listResponse.status).toBe(401);

  const revokeResponse = await controller.revokeInvite(jsonRequest({ token: "invite-1" }), undefined);
  expect(revokeResponse.status).toBe(401);

  const acceptResponse = await controller.acceptInvite(jsonRequest({ token: "invite-1" }), undefined);
  expect(acceptResponse.status).toBe(401);
});

test("Edge case: authenticated non-owner cannot invite (403)", async () => {
  const memberContext = {
    userId: 2,
    tenantId: 1,
    role: "user",
    planTier: "free",
    userStatus: "active",
  } as const;

  const fakeRepo: FakeOrgRepository = {
    getMemberRole: async () => ({
      grantedRole: "viewer",
      orgDomain: "org_a.com",
      organizationId: 1,
    }),
  };

  const middleware = requireOrgRole(["internal_owner"], fakeRepo);
  const req = jsonRequest({ orgId: 1, email: "user_B@test.com", role: "viewer" });
  const result = await middleware(req, memberContext as any);
  expect(result.errorResponse).toBeDefined();
  expect(result.errorResponse?.status).toBe(403);
});

test("Edge case: internal owner may invite external email from another org", async () => {
  const service = new OrganizationService({
    createInvitation: async () => 1,
  } as any);

  const controller = new OrganizationController(service, {} as UserService);
  const mockCreate = async (
    tenantId: number,
    organizationId: number,
    email: string,
    token: string,
    role: string,
    invitedByUserId: number,
    expiresAt: string | null,
  ) => 1;
  (service as any).createInvitation = mockCreate;

  const req = jsonRequest({ orgId: 1, email: "user_external@org-b.com", role: "viewer" });
  const response = await controller.inviteMember(
    req,
    {
      userId: 1,
      tenantId: 1,
      role: "platform_admin",
      planTier: "free",
      userStatus: "active",
      orgId: 1,
      orgRole: "internal_owner",
      orgDomain: "org_a.com",
    } as any,
  );

  expect(response.status).toBe(201);
});

test("Edge case: owner from Org_B cannot list or revoke Org_A invites", async () => {
  const fakeRepo: FakeOrgRepository = {
    getMemberRole: async (_userId: number, orgId: number) => {
      if (orgId === 10) return null;
      return {
        grantedRole: "internal_owner",
        orgDomain: "org_b.com",
        organizationId: 20,
      };
    },
  };

  const middleware = requireOrgRole(["internal_owner"], fakeRepo);
  const reqList = getRequest("http://localhost/api/org/invite/list?orgId=10");
  const resultList = await middleware(reqList, {
    userId: 5,
    tenantId: 2,
    role: "platform_admin",
    planTier: "free",
    userStatus: "active",
  } as any);
  expect(resultList.errorResponse).toBeDefined();
  expect(resultList.errorResponse?.status).toBe(403);

  const reqRevoke = jsonRequest({ token: "invite-1", orgId: 10 });
  const resultRevoke = await middleware(reqRevoke, {
    userId: 5,
    tenantId: 2,
    role: "platform_admin",
    planTier: "free",
    userStatus: "active",
  } as any);
  expect(resultRevoke.errorResponse).toBeDefined();
  expect(resultRevoke.errorResponse?.status).toBe(403);
});
