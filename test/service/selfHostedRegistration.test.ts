import { describe, expect, test } from "bun:test";
import { UserService } from "../../src/users/service";
import type { GrantedRole } from "../../src/types";

describe("UserService self-hosted registration", () => {
  test("registers every new user in the same tenant as a viewer", async () => {
    const memberships: Array<{
      tenantId: number;
      organizationId: number;
      userId: number;
      role: GrantedRole;
    }> = [];
    let nextUserId = 1;

    const db = {
      transaction: async <T>(callback: () => Promise<T>): Promise<T> => callback(),
    };
    const tenantRepo = {
      isDemoOrganizationDomain: () => Promise.resolve(false),
      getOrCreateSelfHostedTenant: () => Promise.resolve(41),
      linkOrganization: (
        tenantId: number,
        organizationId: number,
        userId: number,
        role: GrantedRole,
      ) => {
        memberships.push({ tenantId, organizationId, userId, role });
        return Promise.resolve();
      },
    };
    const userRepo = {
      findUserByEmail: () => Promise.resolve(undefined),
      createNewUser: () => Promise.resolve(nextUserId++),
    };
    const organizationRepo = {
      findOrCreate: () => Promise.resolve(99),
    };

    const service = new UserService(
      db as never,
      tenantRepo as never,
      userRepo as never,
      organizationRepo as never,
    );

    const first = await service.registerUser({
      email: "first@example.test",
      password: "password-1",
      companyName: "example.test Workspace",
      tenantType: "company_internal",
      domainRoot: "example.test",
    });
    const second = await service.registerUser({
      email: "second@another.test",
      password: "password-2",
      companyName: "another.test Workspace",
      tenantType: "mssp_auditor",
      domainRoot: "another.test",
    });

    expect(first.tenantId).toBe(41);
    expect(second.tenantId).toBe(41);
    expect(memberships).toHaveLength(2);
    expect(memberships.map((membership) => membership.tenantId)).toEqual([41, 41]);
    expect(memberships.map((membership) => membership.role)).toEqual(["viewer", "viewer"]);
  });
});
