import { describe, expect, test } from "bun:test";
import { UserService } from "../../src/users/service";
import type { GrantedRole } from "../../src/types";

describe("UserService self-hosted registration", () => {
  test("promotes the first registered user to internal owner and keeps later users as viewers", async () => {
    const memberships: Array<{
      tenantId: number;
      organizationId: number;
      userId: number;
      role: GrantedRole;
    }> = [];
    let nextUserId = 1;
    let existingOrganizationId: number | null = null;
    let organizationCreationCount = 0;

    const db = {
      transaction: <T>(callback: () => Promise<T>): Promise<T> => callback(),
    };
    const tenantRepo = {
      getOrCreateSelfHostedTenant: () => Promise.resolve(41),
      linkOrganization: (
        tenantId: number,
        organizationId: number,
        userId: number,
        role: GrantedRole,
      ) => {
        memberships.push({ tenantId, organizationId, userId, role });
        existingOrganizationId = organizationId;
        return Promise.resolve();
      },
    };
    const userRepo = {
      findUserByEmail: () => Promise.resolve(undefined),
      countUsersByTenant: () => Promise.resolve(nextUserId - 1),
      createNewUser: () => Promise.resolve(nextUserId++),
    };
    const organizationRepo = {
      findOrganizationForTenant: () => Promise.resolve(existingOrganizationId),
      findOrCreate: () => {
        organizationCreationCount += 1;
        existingOrganizationId = 99;
        return Promise.resolve(99);
      },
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
    expect(memberships.map((membership) => membership.role)).toEqual(["internal_owner", "viewer"]);
    expect(memberships.map((membership) => membership.organizationId)).toEqual([99, 99]);
    expect(organizationCreationCount).toBe(1);
  });
});
