import { describe, expect, test } from "bun:test";
import { ScanController } from "../../src/scanner/controller";

const context = {
  userId: 17,
  tenantId: 41,
  role: "user" as const,
  planTier: "premium" as const,
  userStatus: "active" as const,
  tenant_type: "company_internal" as const,
};

describe("ScanController organization-scoped dashboard", () => {
  test("forwards organizationId to the dashboard service", async () => {
    let received: unknown[] | null = null;
    const service = {
      getLatestScanDashboard: (...args: unknown[]) => {
        received = args;
        return Promise.resolve(null);
      },
    };
    const controller = new ScanController(service as never, {} as never);

    const response = await controller.getLastScan(
      new Request("http://localhost/api/scan/last?organizationId=901"),
      context,
    );

    expect(response.status).toBe(200);
    expect(received?.[0]).toBeNull();
    expect(received?.[1]).toBe(context.tenantId);
    expect(received?.[2]).toBe(context.userId);
    expect(received?.[6]).toBe(901);
  });

  test("rejects invalid organizationId before querying the service", async () => {
    let serviceCalled = false;
    const service = {
      getLatestScanDashboard: () => {
        serviceCalled = true;
        return Promise.resolve(null);
      },
    };
    const controller = new ScanController(service as never, {} as never);

    const response = await controller.getLastScan(
      new Request("http://localhost/api/scan/last?organizationId=0"),
      context,
    );

    expect(response.status).toBe(400);
    expect(serviceCalled).toBe(false);
  });

  test("lists memberships for self-hosted users without requiring MSSP tenant type", async () => {
    let received: unknown[] | null = null;
    const service = {
      getMyLatestCompletedOrganizations: (...args: unknown[]) => {
        received = args;
        return Promise.resolve([]);
      },
    };
    const controller = new ScanController(service as never, {} as never);

    const response = await controller.getMyOrganizations(
      new Request("http://localhost/api/scans/my-organizations"),
      context,
    );
    const body = await response.json();

    expect(response.status).toBe(200);
    expect(body.data).toEqual([]);
    expect(received).toEqual([context.tenantId, context.userId]);
  });
});
