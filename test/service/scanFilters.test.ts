import { describe, expect, test } from "bun:test";
import type { PostgresDatabase } from "../../infra/postgres";
import { parseScanHostFilters } from "../../src/scanner/domain/scanFilters";
import { PostgresScanRepository } from "../../src/scanner/repository";

describe("scan host filters", (): void => {
  test("parses repeated and comma-separated include/exclude values", (): void => {
    const result = parseScanHostFilters(
      new URLSearchParams(
        "include.asn=as64500&include.httpStatus=0,200,301&include.ports=80&include.ports=443,80&include.webTechStack=Apache%202.2.2&exclude.ports=22&exclude.httpStatus=500&exclude.webTechStack=nginx",
      ),
    );

    expect(result.error).toBeNull();
    expect(result.filters).toEqual({
      include: {
        asn: ["AS64500"],
        httpStatus: [0, 200, 301],
        ports: [80, 443],
        webTechStack: ["apache 2.2.2"],
      },
      exclude: { asn: [], httpStatus: [500], ports: [22], webTechStack: ["nginx"] },
    });
  });

  test("leaves both filter sets empty by default and rejects invalid values", (): void => {
    const defaults = parseScanHostFilters(new URLSearchParams());
    const invalid = parseScanHostFilters(
      new URLSearchParams("include.ports=0&exclude.httpStatus=700"),
    );

    expect(defaults.filters?.include.ports).toEqual([]);
    expect(defaults.filters?.exclude.asn).toEqual([]);
    expect(invalid.filters).toBeNull();
    expect(invalid.error).toContain("include.ports");
  });

  test("binds filter values and IP before pagination parameters", async (): Promise<void> => {
    let capturedQuery = "";
    let capturedParameters: unknown[] = [];
    const database = {
      prepare: (query: string): { all: (...parameters: unknown[]) => Promise<[]> } => ({
        all: (...parameters: unknown[]): Promise<[]> => {
          capturedQuery = query;
          capturedParameters = parameters;
          return Promise.resolve([]);
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresScanRepository(database);
    const filters = {
      include: {
        asn: ["AS64500"],
        httpStatus: [200, 301],
        ports: [80, 443],
        webTechStack: ["apache 2.2.2"],
      },
      exclude: { asn: [], httpStatus: [500], ports: [22], webTechStack: ["nginx"] },
    };

    await repository.findTargetsMetadataByScanId(9, 4, 2, 10, filters, "203.0.113.8");

    expect(capturedQuery).toContain("LOWER(COALESCE(i.asn, '')) = ANY($3::text[])");
    expect(capturedQuery).toContain("COALESCE(t.status_code, 0) = ANY($4::int[])");
    expect(capturedQuery).toContain("EXISTS (SELECT 1 FROM ports fp");
    expect(capturedQuery).toContain("NOT EXISTS (SELECT 1 FROM ports fp");
    expect(capturedQuery).toContain("http_stack fh");
    expect(capturedQuery).toContain("t.ip = $10");
    expect(capturedQuery).toContain("LIMIT $11 OFFSET $12");
    expect(capturedParameters).toEqual([
      9,
      4,
      ["as64500"],
      [200, 301],
      [500],
      [80, 443],
      [22],
      ["apache 2.2.2"],
      ["nginx"],
      "203.0.113.8",
      10,
      10,
    ]);
  });

  test("orders IP groups by matching host count, then by numeric IP address", async (): Promise<void> => {
    let capturedQuery = "";
    let capturedParameters: unknown[] = [];
    const database = {
      prepare: (query: string): { all: (...parameters: unknown[]) => Promise<[]> } => ({
        all: (...parameters: unknown[]): Promise<[]> => {
          capturedQuery = query;
          capturedParameters = parameters;
          return Promise.resolve([]);
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresScanRepository(database);
    const filters = {
      include: { asn: [], httpStatus: [], ports: [], webTechStack: [] },
      exclude: { asn: ["AS64500"], httpStatus: [], ports: [22], webTechStack: [] },
    };

    await repository.findIpGroupsByScanId(9, 4, 1, 25, filters);

    expect(capturedQuery).toContain('ORDER BY "subdomainCount" DESC, t.ip::inet ASC');
    expect(capturedQuery).toContain("t.ip <> '0.0.0.0'");
    expect(capturedQuery).toContain("NOT EXISTS (SELECT 1 FROM ports fp");
    expect(capturedParameters).toEqual([9, 4, ["as64500"], [22], 25, 0]);
  });

  test("returns scan-wide filter options for dynamic frontend filters", async (): Promise<void> => {
    let capturedQuery = "";
    const options = {
      httpStatus: [0, 200, 429],
      Ports: [80, 443],
      ASN: ["AS64500"],
      webTechStack: ["Apache 2.2.2", "nginx"],
    };
    const database = {
      prepare: (query: string): { get: (...parameters: unknown[]) => Promise<typeof options> } => ({
        get: (...parameters: unknown[]): Promise<typeof options> => {
          capturedQuery = query;
          expect(parameters).toEqual([27, 4]);
          return Promise.resolve(options);
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresScanRepository(database);

    const result = await repository.getScanFilterOptions(27, 4);

    expect(capturedQuery).toContain('AS "httpStatus"');
    expect(capturedQuery).toContain('AS "webTechStack"');
    expect(result).toEqual(options);
  });
});
