import { describe, expect, test } from "bun:test";
import { ScanService } from "../../src/scanner/service";
import type { PostgresScanRepository } from "../../src/scanner/repository";

describe("ScanService pagination metadata", (): void => {
  test("getLatestScanDashboard reports global host count and page state", async (): Promise<void> => {
    const repository = {
      findLastScanByTarget: async (): Promise<{
        scanId: number;
        targetRoot: string;
        createdAt: string;
        scanTenantId: number;
      }> => ({
        scanId: 7,
        targetRoot: "example.com",
        createdAt: "2026-11-04T00:00:00.000Z",
        scanTenantId: 2,
      }),
      findTargetsMetadataByScanId: async (): Promise<[]> => [],
      countTargetsByScanId: async (): Promise<number> => 5,
      countAssetsInPreviousScan: async (): Promise<number> => 3,
      getScanFilterOptions: async (): Promise<{
        httpStatus: number[];
        Ports: number[];
        ASN: string[];
        webTechStack: string[];
      }> => ({
        httpStatus: [200, 429],
        Ports: [80, 443],
        ASN: ["AS64500"],
        webTechStack: ["Apache 2.2.2"],
      }),
    } as unknown as PostgresScanRepository;
    const service = new ScanService(
      repository,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    const report = await service.getLatestScanDashboard("example.com", 2, 20, 2, 2);

    expect(report?.totalHosts).toBe(5);
    expect(report?.hosts).toHaveLength(0);
    expect(report?.filters).toEqual({
      httpStatus: [200, 429],
      Ports: [80, 443],
      ASN: ["AS64500"],
      webTechStack: ["Apache 2.2.2"],
    });
    expect(report?.pagination).toEqual({
      page: 2,
      limit: 2,
      total: 5,
      totalPages: 3,
      hasNext: true,
      hasPrevious: true,
    });
  });

  test("getScanHostsForDelta reports the same pagination contract", async (): Promise<void> => {
    const repository = {
      findTargetsMetadataByScanId: async (): Promise<[]> => [],
      countTargetsByScanId: async (): Promise<number> => 5,
      getScanFilterOptions: async (): Promise<{
        httpStatus: number[];
        Ports: number[];
        ASN: string[];
        webTechStack: string[];
      }> => ({
        httpStatus: [0, 301],
        Ports: [],
        ASN: [],
        webTechStack: [],
      }),
    } as unknown as PostgresScanRepository;
    const service = new ScanService(
      repository,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    const report = await service.getScanHostsForDelta(7, 2, 3, 2);

    expect(report.totalHosts).toBe(5);
    expect(report.hosts).toHaveLength(0);
    expect(report.filters.httpStatus).toEqual([0, 301]);
    expect(report.pagination).toEqual({
      page: 3,
      limit: 2,
      total: 5,
      totalPages: 3,
      hasNext: false,
      hasPrevious: true,
    });
  });
});
