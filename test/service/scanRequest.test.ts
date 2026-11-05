import { describe, expect, test } from "bun:test";
import { ScanController } from "../../src/scanner/controller";
import { StartScanRequestSchema } from "../../src/scanner/domain/scanRequest";

describe("start scan request parsing", (): void => {
  test("normalizes an HTTPS URL to a hostname without path or trailing slash", (): void => {
    const parsed = StartScanRequestSchema.safeParse({
      target: "  https://dominio.com.ar/path/  ",
      isOsintMode: true,
    });

    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data.target).toBe("dominio.com.ar");
      expect(parsed.data.isOsintMode).toBe(true);
    }
  });

  test("accepts a hostname without a protocol and rejects invalid targets", (): void => {
    expect(StartScanRequestSchema.parse({ target: "dominio.com" }).target).toBe("dominio.com");
    expect(StartScanRequestSchema.safeParse({ target: "localhost:8080" }).success).toBe(false);
  });

  test("passes only the normalized target to the scan service", async (): Promise<void> => {
    let received: unknown[] = [];
    const scanService = {
      startScan: async (...args: unknown[]): Promise<number> => {
        received = args;
        return 42;
      },
    };
    const controller = new ScanController(scanService as never, {} as never);
    const context = {
      userId: 7,
      tenantId: 3,
      role: "user",
      planTier: "free",
      userStatus: "active",
      tenant_type: "mssp_auditor",
    } as never;
    const response = await controller.startScan(
      new Request("http://localhost/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "https://dominio.com.ar/", isOsintMode: true }),
      }),
      context,
    );

    expect(response.status).toBe(200);
    expect(received[1]).toBe("dominio.com.ar");
    expect(received[4]).toBe("dominio.com.ar");
    expect(received[5]).toEqual({ target: "dominio.com.ar", isOsintMode: true });
  });
});
