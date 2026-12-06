import { describe, expect, test } from "bun:test";
import { OrganizationService } from "../../src/organizations/service";

describe("OrganizationService self-hosted membership", () => {
  test("allows adding an existing user from the installation tenant", () => {
    const calls: unknown[][] = [];
    const repository = {
      addMember: (...args: unknown[]) => {
        calls.push(args);
        return Promise.resolve(true);
      },
    };
    const userService = {
      findUserByEmail: () =>
        Promise.resolve({
          id: 52,
          tenant_id: 41,
          email: "employee@example.test",
          password_hash: "hash",
          role: "user",
          status: "active",
          tenant_type: "company_internal",
        }),
    };
    const service = new OrganizationService(repository as never, userService as never, {} as never);

    return service.addMember(41, 99, "viewer", 17, "employee@example.test").then((added) => {
      expect(added).toBe(true);
      expect(calls).toEqual([[41, 99, 52, "viewer", 17]]);
    });
  });

  test("rejects a user outside the installation tenant before writing membership", async () => {
    let repositoryCalls = 0;
    const repository = {
      addMember: () => {
        repositoryCalls += 1;
        return Promise.resolve(true);
      },
    };
    const userService = {
      findUserByEmail: () =>
        Promise.resolve({
          id: 53,
          tenant_id: 42,
          email: "external@example.test",
          password_hash: "hash",
          role: "user",
          status: "active",
          tenant_type: "company_internal",
        }),
    };
    const service = new OrganizationService(repository as never, userService as never, {} as never);

    let rejection: unknown;
    try {
      await service.addMember(41, 99, "viewer", 17, "external@example.test");
    } catch (error) {
      rejection = error;
    }

    expect(rejection).toBeInstanceOf(Error);
    if (rejection instanceof Error) {
      expect(rejection.message).toBe("Users must belong to this self-hosted installation");
    }
    expect(repositoryCalls).toBe(0);
  });
});
