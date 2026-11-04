import { describe, expect, test } from "bun:test";
import { ScanService } from "../../src/scanner/service";
import type { PostgresScanRepository } from "../../src/scanner/repository";

describe("ScanService pagination metadata", () => {
  test("getLatestScanDashboard reports global host count and page state", async () => {
    const repository = {
      findLastScanByTarget: async () => ({
        scanId: 7,
        targetRoot: "example.com",
        createdAt: "2026-11-04T00:00:00.000Z",
      }),
      findTargetsMetadataByScanId: async () => [],
      countTargetsByScanId: async () => 5,
      countAssetsInPreviousScan: async () => 3,
    } as unknown as PostgresScanRepository;
    const service = new ScanService(
      repository,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    const report = await service.getLatestScanDashboard("example.com", 2, 2, 2);

    expect(report?.totalHosts).toBe(5);
    expect(report?.hosts).toHaveLength(0);
    expect(report?.pagination).toEqual({
      page: 2,
      limit: 2,
      total: 5,
      totalPages: 3,
      hasNext: true,
      hasPrevious: true,
    });
  });

  test("getScanHostsForDelta reports the same pagination contract", async () => {
    const repository = {
      findTargetsMetadataByScanId: async () => [],
      countTargetsByScanId: async () => 5,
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