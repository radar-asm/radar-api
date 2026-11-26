import { describe, expect, mock, test } from "bun:test";
import { ScanService } from "../../src/scanner/service";

describe("ScanService.startScan permissions", (): void => {
  test("rejects viewer and banned organization members before creating a scan", async (): Promise<void> => {
    const createScanWithOptionalUser = mock((): Promise<number> => Promise.resolve(1));
    let grantedRole = "banned";

    const organizationService = {
      findOrg: mock((): Promise<{ verified: number }> => Promise.resolve({ verified: 1 })),
      findUserOrganizationByDomain: mock(
        (): Promise<{
          organization_id: number;
          root_domain: string;
          verified: number;
          granted_role: string;
        }> =>
          Promise.resolve({
            organization_id: 42,
            root_domain: "example.com",
            verified: 1,
            granted_role: grantedRole,
          }),
      ),
    };

    for (const role of ["banned", "viewer"]) {
      grantedRole = role;

      const scanRepository = {
        createScanWithOptionalUser,
      };
      const service = new ScanService(
        scanRepository as never,
        {} as never,
        {} as never,
        organizationService as never,
        {} as never,
        {} as never,
      );

      let caughtError: unknown;
      try {
        await service.startScan(
          3,
          "https://example.com",
          false,
          {
            userId: 7,
            tenantId: 3,
            role: "user",
            planTier: "free",
            userStatus: "active",
            tenant_type: "mssp_auditor",
          },
          "example.com",
          { target: "https://example.com" },
          7,
        );
      } catch (error: unknown) {
        caughtError = error;
      }

      expect(caughtError).toMatchObject({ statusCode: 403 });
    }

    expect(createScanWithOptionalUser).not.toHaveBeenCalled();
  });
});
