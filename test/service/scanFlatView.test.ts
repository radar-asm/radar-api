import { describe, expect, test } from "bun:test";
import { PostgresScanRepository } from "../../src/scanner/repository";
import { ScanService } from "../../src/scanner/service";

describe("Flat View IP grouping", () => {
  test("orders IP groups by subdomain count and numeric IP address", async () => {
    const statements: string[] = [];
    const database = {
      prepare: (sql: string) => ({
        all: () => {
          statements.push(sql);
          return Promise.resolve([]);
        },
      }),
    };
    const repository = new PostgresScanRepository(database as never);

    const groups = await repository.findIpGroupsByScanId(8, 5, 1, 20);

    expect(groups).toEqual([]);
    expect(statements).toHaveLength(1);
    expect(statements[0]).toContain(
      'ORDER BY "subdomainCount" DESC, t.ip::inet ASC',
    );
  });

  test("returns paginated IP root nodes for the hierarchical tree", async () => {
    const repository = {
      findIpGroupsByScanId: () =>
        Promise.resolve([
          { ip: "192.0.2.10", subdomainCount: 12, asn: "AS64500" },
          { ip: "192.0.2.2", subdomainCount: 4, asn: null },
        ]),
      countIpGroupsByScanId: () => Promise.resolve(27),
    };
    const service = new ScanService(
      repository as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    const result = await service.getScanIpGroups(8, 5, 2, 20);

    expect(result).toEqual({
      scanId: 8,
      ips: [
        { ip: "192.0.2.10", subdomainCount: 12, asn: "AS64500" },
        { ip: "192.0.2.2", subdomainCount: 4, asn: null },
      ],
      pagination: {
        page: 2,
        limit: 20,
        total: 27,
        totalPages: 2,
        hasNext: false,
        hasPrevious: true,
      },
    });
  });
});
