import { expect, test } from "bun:test";
import type { EmailService } from "../../helpers/emailService";
import { requireOrgRole, requireTenantType } from "../../middlewares/orgrole";
import { OrganizationController } from "../../src/organizations/controller";
import type { PostgresOrganizationRepository } from "../../src/organizations/repository";
import { OrganizationService } from "../../src/organizations/service";
import type { AuthContext } from "../../src/types";
import type { UserService } from "../../src/users/service";

interface TestOrgAuthContext extends AuthContext {
  orgId: number;
  orgRole: "viewer" | "internal_owner" | "external_auditor";
  orgDomain: string;
}
type FakeOrgRepository = {
  getMemberRole(
    userId: number,
    orgId: number,
  ): Promise<{
    grantedRole: "viewer" | "internal_owner";
    orgDomain: string;
    organizationId: number;
  } | null>;
};

function jsonRequest(body: object, url = "http://localhost/api/org/invite"): Request {
  return new Request(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

function getRequest(url: string): Request {
  return new Request(url, { method: "GET" });
}

test("Edge case: unauthenticated operations return 401", async (): Promise<void> => {
  const controller = new OrganizationController(
    {} as unknown as OrganizationService,
    {} as unknown as UserService,
  );

  const inviteResponse = await controller.inviteMember(
    jsonRequest({ email: "user_B@test.com", orgId: 1, role: "viewer" }),
    undefined,
  );
  expect(inviteResponse.status).toBe(401);

  const listResponse = await controller.listInvites(
    getRequest("http://localhost/api/org/invite/list?orgId=1"),
    undefined,
  );
  expect(listResponse.status).toBe(401);

  const revokeResponse = await controller.revokeInvite(
    jsonRequest({ token: "invite-1" }),
    undefined,
  );
  expect(revokeResponse.status).toBe(401);

  const acceptResponse = await controller.acceptInvite(
    jsonRequest({ token: "invite-1" }),
    undefined,
  );
  expect(acceptResponse.status).toBe(401);
});

test("Edge case: authenticated non-owner cannot invite (403)", async (): Promise<void> => {
  const memberContext = {
    userId: 2,
    tenantId: 1,
    role: "user",
    planTier: "free",
    userStatus: "active",
  } as const;

  const fakeRepo: FakeOrgRepository = {
    getMemberRole: (): Promise<{
      grantedRole: "viewer" | "internal_owner";
      orgDomain: string;
      organizationId: number;
    } | null> =>
      Promise.resolve({
        grantedRole: "viewer",
        orgDomain: "org_a.com",
        organizationId: 1,
      }),
  };

  const middleware = requireOrgRole(["internal_owner"], fakeRepo);
  const req = jsonRequest({ orgId: 1, email: "user_B@test.com", role: "viewer" });
  const result = await middleware(req, memberContext as unknown as AuthContext);
  expect(result.errorResponse).toBeDefined();
  expect(result.errorResponse?.status).toBe(403);
});

test("Edge case: internal owner may invite external email from another org", async (): Promise<void> => {
  const service = new OrganizationService(
    {
      createInvitation: (): Promise<number> => Promise.resolve(1),
      findInvitationByToken: (): Promise<null> => Promise.resolve(null),
    } as unknown as PostgresOrganizationRepository,
    {} as unknown as UserService,
    {
      sendInvitationEmail: (): Promise<void> => Promise.resolve(),
    } as unknown as EmailService,
  );

  const controller = new OrganizationController(service, {} as unknown as UserService);

  const req = jsonRequest({ orgId: 1, email: "user_external@org-b.com", role: "viewer" });
  const response = await controller.inviteMember(req, {
    userId: 1,
    tenantId: 1,
    role: "platform_admin",
    planTier: "free",
    userStatus: "active",
    orgId: 1,
    orgRole: "internal_owner",
    orgDomain: "org_a.com",
  } as unknown as TestOrgAuthContext);

  expect(response.status).toBe(201);
});

test("Edge case: owner from Org_B cannot list or revoke Org_A invites", async (): Promise<void> => {
  const fakeRepo: FakeOrgRepository = {
    getMemberRole: (
      _userId: number,
      orgId: number,
    ): Promise<{
      grantedRole: "viewer" | "internal_owner";
      orgDomain: string;
      organizationId: number;
    } | null> => {
      if (orgId === 10) return Promise.resolve(null);
      return Promise.resolve({
        grantedRole: "internal_owner",
        orgDomain: "org_b.com",
        organizationId: 20,
      });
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
  } as unknown as AuthContext);
  expect(resultList.errorResponse).toBeDefined();
  expect(resultList.errorResponse?.status).toBe(403);

  const reqRevoke = jsonRequest({ token: "invite-1", orgId: 10 });
  const resultRevoke = await middleware(reqRevoke, {
    userId: 5,
    tenantId: 2,
    role: "platform_admin",
    planTier: "free",
    userStatus: "active",
  } as unknown as AuthContext);
  expect(resultRevoke.errorResponse).toBeDefined();
  expect(resultRevoke.errorResponse?.status).toBe(403);
});


test("Self-hosted company_internal users can accept and reject organization invitations", (): void => {
  const companyInternalOnly = requireTenantType(["company_internal"]);
  const context: AuthContext = {
    userId: 17,
    tenantId: 41,
    role: "user",
    planTier: "premium",
    userStatus: "active",
    tenant_type: "company_internal",
  };

  const acceptance = companyInternalOnly(
    getRequest("http://localhost/api/org/invite/accept?token=invite-123"),
    context,
  );
  const rejection = companyInternalOnly(
    jsonRequest(
      { token: "invite-123" },
      "http://localhost/api/org/invite/reject",
    ),
    context,
  );

  expect(acceptance.errorResponse).toBeUndefined();
  expect(acceptance.newContext).toEqual(context);
  expect(rejection.errorResponse).toBeUndefined();
  expect(rejection.newContext).toEqual(context);
});

test("Self-hosted invitation tenant gate rejects MSSP tenants", (): void => {
  const companyInternalOnly = requireTenantType(["company_internal"]);
  const context: AuthContext = {
    userId: 18,
    tenantId: 42,
    role: "user",
    planTier: "premium",
    userStatus: "active",
    tenant_type: "mssp_auditor",
  };

  const result = companyInternalOnly(
    getRequest("http://localhost/api/org/invite/accept?token=invite-123"),
    context,
  );

  expect(result.errorResponse?.status).toBe(403);
  expect(result.newContext).toBeUndefined();
});
