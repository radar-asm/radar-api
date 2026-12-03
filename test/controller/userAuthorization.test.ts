import { describe, expect, test } from "bun:test";
import { UserController } from "../../src/users/controller";

const context = {
  userId: 17,
  tenantId: 41,
  role: "user" as const,
  planTier: "premium" as const,
  userStatus: "active" as const,
  tenant_type: "company_internal" as const,
};

describe("UserController profile authorization", () => {
  test("rejects a request for another user's profile without querying it", async () => {
    let queriedUserId: number | null = null;
    const controller = new UserController({
      getUserById: (userId: number) => {
        queriedUserId = userId;
        return Promise.resolve({ userId });
      },
    } as never);

    const response = await controller.getUserById(
      new Request("http://localhost/api/user?userId=18"),
      context,
    );

    expect(response.status).toBe(403);
    expect(queriedUserId).toBeNull();
  });

  test("uses the authenticated user when userId is omitted", async () => {
    const controller = new UserController({
      getUserById: (userId: number) => Promise.resolve({ userId }),
    } as never);

    const response = await controller.getUserById(
      new Request("http://localhost/api/user"),
      context,
    );
    const body = (await response.json()) as { body: { userId: number } };

    expect(response.status).toBe(200);
    expect(body.body.userId).toBe(context.userId);
  });

  test("rejects malformed user identifiers", async () => {
    const controller = new UserController({
      getUserById: () => Promise.resolve(undefined),
    } as never);
    const response = await controller.getUserById(
      new Request("http://localhost/api/user?userId=not-a-number"),
      context,
    );
    expect(response.status).toBe(400);
  });
});
