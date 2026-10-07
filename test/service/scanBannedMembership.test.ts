import { describe, expect, test, mock } from "bun:test";
import { ScanController } from "../../src/scanner/controller";

describe("ScanController.startScan permissions", (): void => {
  test("rejects viewer and banned organization members with a permissions error", async (): Promise<void> => {
    const startScan = mock(async (): Promise<number> => 1);
    let grantedRole = "banned";
    const orgController = {
      findOrgByDomain: mock(async (): Promise<{ verified: number }> => ({ verified: 1 })),
      findUserOrganizationByDomain: mock(
        async (): Promise<{
          organization_id: number;
          root_domain: string;
          verified: number;
          granted_role: string;
        }> => ({
          organization_id: 42,
          root_domain: "example.com",
          verified: 1,
          granted_role: grantedRole,
        }),
      ),
    };

    for (const role of ["banned", "viewer"]) {
      grantedRole = role;
      const controller = new ScanController(
        {} as never,
        { startScan } as never,
        {} as never,
        new Map(),
        orgController as never,
      );
      const request = new Request("https://api.radar.test/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "https://example.com" }),
      });

      const response = await controller.startScan(request, {
        userId: 7,
        tenantId: 3,
        role: "user",
        planTier: "free",
        userStatus: "active",
        tenant_type: "mssp_auditor",
      });

      expect(response.status).toBe(403);
      expect(await response.json()).toEqual({
        error: "Error de permisos",
        message: "No tenés permiso para escanear esta organización.",
      });
    }

    expect(startScan).not.toHaveBeenCalled();
  });
});
