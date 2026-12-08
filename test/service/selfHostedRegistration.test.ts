import { describe, expect, test } from "bun:test";
import { jwtVerify } from "jose";
import { JWT_SECRET } from "../../src/auth";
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
      domainRoot: "example.test",
    });
    const second = await service.registerUser({
      email: "second@another.test",
      password: "password-2",
      companyName: "another.test Workspace",
      domainRoot: "another.test",
    });

    expect(first.tenantId).toBe(41);
    expect(second.tenantId).toBe(41);
    expect(memberships).toHaveLength(2);
    expect(memberships.map((membership) => membership.tenantId)).toEqual([41, 41]);
    expect(memberships.map((membership) => membership.role)).toEqual(["viewer", "viewer"]);
    expect(memberships.map((membership) => membership.organizationId)).toEqual([99, 99]);
    expect(organizationCreationCount).toBe(1);
  });

  test("includes the tenant type in signed session claims for the frontend contract", async () => {
    const password = "password-123";
    const passwordHash = await Bun.password.hash(password, {
      algorithm: "bcrypt",
      cost: 10,
    });
    const user = {
      id: 7,
      tenant_id: 41,
      email: "owner@example.test",
      password_hash: passwordHash,
      role: "user" as const,
      status: "active" as const,
      tenant_type: "company_internal" as const,
    };
    const tenant = {
      id: 41,
      name: "example.test Workspace",
      plan_tier: "premium" as const,
      stripe_customer_id: null,
      tenant_type: "company_internal" as const,
      created_at: new Date(),
    };
    const service = new UserService(
      {} as never,
      { getTenantById: () => Promise.resolve(tenant) } as never,
      { findUserByEmail: () => Promise.resolve(user) } as never,
      {} as never,
    );

    const result = await service.login(user.email, password);
    const { payload } = await jwtVerify(result.jwt, JWT_SECRET);

    expect(payload.tenant_type).toBe("company_internal");
    expect(payload.purpose).toBe("session");
    expect(payload.tenantId).toBe(tenant.id);
  });

});
