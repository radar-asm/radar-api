import { describe, expect, test } from "bun:test";
import type { PostgresDatabase } from "../../infra/postgres";
import { DeltaEngineService } from "../../src/delta/deltaService";
import type { ScanReportPdfService } from "../../src/scanner/domain/services/scanReportPdfService";
import { PostgresScanRepository } from "../../src/scanner/repository";
import { ScanService } from "../../src/scanner/service";

describe("scan access and auditor organization history", (): void => {
  test("lists at most five latest completed scans for organizations where the user is owner, auditor or viewer", async (): Promise<void> => {
    let capturedQuery = "";
    let capturedParameters: unknown[] = [];
    const expected = [
      {
        organizationId: 12,
        organizationName: "Example Org",
        targetRoot: "example.com",
        scanId: 81,
        createdAt: "2026-11-05T10:00:00.000Z",
      },
    ];
    const database = {
      prepare: (
        query: string,
      ): { all: (...parameters: unknown[]) => Promise<typeof expected> } => ({
        all: (...parameters: unknown[]): Promise<typeof expected> => {
          capturedQuery = query;
          capturedParameters = parameters;
          return Promise.resolve(expected);
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresScanRepository(database);

    const result = await repository.getLatestCompletedOrganizationsForUser(7, 42);

    expect(capturedQuery).toContain("s.tenant_id = $1");
    expect(capturedQuery).toContain("membership.tenant_id = $1");
    expect(capturedQuery).toContain(
      "membership.granted_role IN ('internal_owner', 'external_auditor', 'viewer')",
    );
    expect(capturedQuery).toContain("s.status = 'completed'");
    expect(capturedQuery).toContain("PARTITION BY s.organization_id");
    expect(capturedQuery).toContain("WHERE scan_rank = 1");
    expect(capturedQuery).toContain("LIMIT 5");
    expect(capturedParameters).toEqual([7, 42]);
    expect(result).toEqual(expected);
  });

  test("resolves a scan tenant for its creator, an internal owner, an external auditor, or a viewer", async (): Promise<void> => {
    let capturedQuery = "";
    let capturedParameters: unknown[] = [];
    const database = {
      prepare: (
        query: string,
      ): { get: (...parameters: unknown[]) => Promise<{ scanTenantId: number }> } => ({
        get: (...parameters: unknown[]): Promise<{ scanTenantId: number }> => {
          capturedQuery = query;
          capturedParameters = parameters;
          return Promise.resolve({ scanTenantId: 9 });
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresScanRepository(database);

    const scanTenantId = await repository.getAccessibleScanTenantId(81, 7, 42);

    expect(capturedQuery).toContain("s.tenant_id = $2 AND s.user_id = $3");
    expect(capturedQuery).toContain("membership.tenant_id = $2");
    expect(capturedQuery).toContain(
      "membership.granted_role IN ('internal_owner', 'external_auditor', 'viewer')",
    );
    expect(capturedParameters).toEqual([81, 7, 42]);
    expect(scanTenantId).toBe(9);
  });

  test("scopes domain history to scans by the actor or organizations they can access", async (): Promise<void> => {
    let capturedQuery = "";
    let capturedParameters: unknown[] = [];
    const expected: [] = [];
    const database = {
      prepare: (query: string): { all: (...parameters: unknown[]) => Promise<[]> } => ({
        all: (...parameters: unknown[]): Promise<[]> => {
          capturedQuery = query;
          capturedParameters = parameters;
          return Promise.resolve(expected);
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresScanRepository(database);

    await repository.getRecentScansHistory(
      7,
      42,
      "example.com",
      "2026-11-01 00:00:00.000",
      "2026-11-08 00:00:00.000",
    );

    expect(capturedQuery).toContain("s.target_root = $1");
    expect(capturedQuery).toContain("s.status = 'completed'");
    expect(capturedQuery).toContain("s.created_at >= $4::timestamp");
    expect(capturedQuery).toContain("s.created_at < $5::timestamp");
    expect(capturedQuery).toContain("s.tenant_id = $2 AND s.user_id = $3");
    expect(capturedQuery).toContain(
      "membership.granted_role IN ('internal_owner', 'external_auditor', 'viewer')",
    );
    expect(capturedQuery).toContain("ORDER BY s.created_at DESC, s.id DESC");
    expect(capturedQuery).not.toContain("LIMIT");
    expect(capturedParameters).toEqual([
      "example.com",
      7,
      42,
      "2026-11-01 00:00:00.000",
      "2026-11-08 00:00:00.000",
    ]);
  });

  test("selects only the latest completed domain scan for last_scan", async (): Promise<void> => {
    let capturedArguments: unknown[] = [];
    const history = [
      {
        id: 91,
        createdAt: new Date("2026-11-01T00:00:00.000Z"),
        added: 1,
        removed: 0,
        mutated: 0,
      },
      {
        id: 90,
        createdAt: new Date("2026-10-01T00:00:00.000Z"),
        added: 0,
        removed: 0,
        mutated: 2,
      },
    ];
    const scanRepository = {
      getRecentScansHistory: (...args: unknown[]): Promise<typeof history> => {
        capturedArguments = args;
        return Promise.resolve(history);
      },
    } as unknown as PostgresScanRepository;
    const service = new DeltaEngineService(scanRepository, {} as never);

    const result = await service.getLastsChanges(7, 42, "example.com", {
      period: "last_scan",
      from: null,
      to: null,
    });

    expect(capturedArguments).toEqual([7, 42, "example.com", null, null]);
    expect(result).toEqual([history[0]]);
  });

  test("does not query delta changes when the actor cannot access the scan", async (): Promise<void> => {
    let changesWereRead = false;
    const scanRepository = {
      getAccessibleScanTenantId: (): Promise<null> => Promise.resolve(null),
    } as unknown as PostgresScanRepository;
    const deltaRepository = {
      getFilteredChanges: (): Promise<[]> => {
        changesWereRead = true;
        return Promise.resolve([]);
      },
    } as never;
    const service = new DeltaEngineService(scanRepository, deltaRepository);

    const result = await service.getFilteredChanges(81, undefined, undefined, 7, 42);

    expect(result).toBeNull();
    expect(changesWereRead).toBe(false);
  });

  test("allows custom delta after the shared scan access check succeeds", async (): Promise<void> => {
    const expected = [
      {
        host: "app.example.com",
        changeType: 1,
        field: null,
        oldValue: null,
        newValue: null,
        createdAt: "2026-11-05T10:00:00.000Z",
      },
    ];
    const scanRepository = {
      getAccessibleScanTenantId: (): Promise<number> => Promise.resolve(9),
    } as unknown as PostgresScanRepository;
    const deltaRepository = {
      getFilteredChanges: (): Promise<typeof expected> => Promise.resolve(expected),
    } as never;
    const service = new DeltaEngineService(scanRepository, deltaRepository);

    const result = await service.getFilteredChanges(81, undefined, undefined, 7, 42);

    expect(result).toEqual(expected);
  });

  test("allows PDF export to the scan creator but denies an unrelated user", async (): Promise<void> => {
    const report = {
      scan: {
        id: 81,
        targetRoot: "example.com",
        tenantType: "company_internal",
        internalOwnerAccess: 0,
      },
    } as never;
    const scanRepository = {
      getAccessibleScanTenantId: (
        _scanId: number,
        actorTenantId: number,
        userId: number,
      ): Promise<number | null> => Promise.resolve(actorTenantId === 7 && userId === 42 ? 7 : null),
      getScanReportData: (): Promise<typeof report> => Promise.resolve(report),
    } as unknown as PostgresScanRepository;
    const pdfService = {
      generate: (): Promise<Uint8Array> => Promise.resolve(new Uint8Array([37, 80, 68, 70])),
    } as unknown as ScanReportPdfService;
    const service = new ScanService(
      scanRepository,
      {} as never,
      pdfService,
      {} as never,
      {} as never,
      {} as never,
    );

    const creatorResult = await service.generateScanReport(81, 7, 42);
    const unrelatedResult = await service.generateScanReport(81, 7, 99);

    expect(creatorResult.kind).toBe("ok");
    expect(unrelatedResult.kind).toBe("forbidden");
  });

  test("allows a company scan creator even when they are not the organization owner", async (): Promise<void> => {
    const report = {
      scan: {
        id: 82,
        targetRoot: "example.com",
        tenantType: "company_internal",
        internalOwnerAccess: 0,
      },
    } as never;
    const scanRepository = {
      getAccessibleScanTenantId: (
        _scanId: number,
        actorTenantId: number,
        userId: number,
      ): Promise<number | null> => Promise.resolve(actorTenantId === 7 && userId === 42 ? 7 : null),
      getScanReportData: (): Promise<typeof report> => Promise.resolve(report),
    } as unknown as PostgresScanRepository;
    const pdfService = {
      generate: (): Promise<Uint8Array> => Promise.resolve(new Uint8Array([37, 80, 68, 70])),
    } as unknown as ScanReportPdfService;
    const service = new ScanService(
      scanRepository,
      {} as never,
      pdfService,
      {} as never,
      {} as never,
      {} as never,
    );

    const result = await service.generateScanReport(82, 7, 42);

    expect(result.kind).toBe("ok");
  });

  test("allows an internal owner to export a scan in their organization", async (): Promise<void> => {
    let reportTenantId: number | undefined;
    let actorTenantId: number | undefined;
    const report = {
      scan: {
        id: 81,
        targetRoot: "example.com",
        tenantType: "company_internal",
        internalOwnerAccess: 1,
      },
    } as never;
    const scanRepository = {
      getAccessibleScanTenantId: (): Promise<number | null> => Promise.resolve(7),
      getScanReportData: (
        _scanId: number,
        scanTenant: number,
        _userId: number,
        actorTenant: number,
      ): Promise<typeof report> => {
        reportTenantId = scanTenant;
        actorTenantId = actorTenant;
        return Promise.resolve(report);
      },
    } as unknown as PostgresScanRepository;
    const pdfService = {
      generate: (): Promise<Uint8Array> => Promise.resolve(new Uint8Array([37, 80, 68, 70])),
    } as unknown as ScanReportPdfService;
    const service = new ScanService(
      scanRepository,
      {} as never,
      pdfService,
      {} as never,
      {} as never,
      {} as never,
    );

    const result = await service.generateScanReport(81, 2, 5);

    expect(result.kind).toBe("ok");
    expect(reportTenantId).toBe(7);
    expect(actorTenantId).toBe(2);
  });
});
