import { describe, expect, test } from "bun:test";
import type { PostgresScanRepository } from "../../src/scanner/repository";
import { ScanService } from "../../src/scanner/service";

describe("ScanService pagination metadata", (): void => {
  test("getLatestScanDashboard reports global host count and page state", async (): Promise<void> => {
    const repository = {
      findLastScanByTarget: (): Promise<{
        scanId: number;
        targetRoot: string;
        createdAt: string;
        scanTenantId: number;
      }> =>
        Promise.resolve({
          scanId: 7,
          targetRoot: "example.com",
          createdAt: "2026-11-04T00:00:00.000Z",
          scanTenantId: 2,
        }),
      findTargetsMetadataByScanId: (): Promise<[]> => Promise.resolve([]),
      getScanStatus: (): Promise<string> => Promise.resolve("completed"),
      getScanSummaryTargets: (): Promise<[]> => Promise.resolve([]),
      countTargetsByScanId: (): Promise<number> => Promise.resolve(5),
      countAssetsInPreviousScan: (): Promise<number> => Promise.resolve(3),
      getScanFilterOptions: (): Promise<{
        httpStatus: number[];
        Ports: number[];
        ASN: string[];
        webTechStack: string[];
      }> =>
        Promise.resolve({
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
    expect(report?.summary).toEqual({
      globalRiskScore: "SAFE",
      totalAssets: 0,
      criticalHosts: 0,
      totalVulnerabilities: 0,
      verifiedServers: 0,
    });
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
      findTargetsMetadataByScanId: (): Promise<[]> => Promise.resolve([]),
      getScanStatus: (): Promise<string> => Promise.resolve("completed"),
      getScanSummaryTargets: (): Promise<[]> => Promise.resolve([]),
      countTargetsByScanId: (): Promise<number> => Promise.resolve(5),
      getScanFilterOptions: (): Promise<{
        httpStatus: number[];
        Ports: number[];
        ASN: string[];
        webTechStack: string[];
      }> =>
        Promise.resolve({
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
    expect(report.summary).toEqual({
      globalRiskScore: "SAFE",
      totalAssets: 0,
      criticalHosts: 0,
      totalVulnerabilities: 0,
      verifiedServers: 0,
    });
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
