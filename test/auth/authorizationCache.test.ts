import { describe, expect, test } from "bun:test";
import { AuthorizationCache } from "../../src/auth/authorizationCache";

describe("AuthorizationCache", () => {
  test("loads authorization state once and reuses it until invalidated", async () => {
    let loads = 0;
    const cache = new AuthorizationCache(() => {
      loads += 1;
      return Promise.resolve({
        userStatus: "active",
        memberships: [{ organizationId: 7, orgDomain: "example.test", grantedRole: "viewer" }],
      });
    });

    const first = await cache.get(12, 3);
    const second = await cache.get(12, 3);

    expect(first).toEqual(second);
    expect(loads).toBe(1);

    cache.invalidateUser(12, 3);
    await cache.get(12, 3);

    expect(loads).toBe(2);
  });

  test("isolates cache entries by tenant and user", async () => {
    const loadedKeys: string[] = [];
    const cache = new AuthorizationCache((userId, tenantId) => {
      loadedKeys.push(`${tenantId}:${userId}`);
      return Promise.resolve({ userStatus: "active", memberships: [] });
    });

    await cache.get(1, 10);
    await cache.get(1, 11);
    await cache.get(2, 10);

    expect(loadedKeys).toEqual(["10:1", "11:1", "10:2"]);
  });

  test("returns membership from cached authorization state", async () => {
    const cache = new AuthorizationCache(() =>
      Promise.resolve({
        userStatus: "active",
        memberships: [
          { organizationId: 7, orgDomain: "example.test", grantedRole: "internal_owner" },
        ],
      }),
    );

    const membership = await cache.getMembership(12, 3, 7);
    expect(membership?.grantedRole).toBe("internal_owner");
    expect(await cache.getMembership(12, 3, 99)).toBeNull();
  });
});
