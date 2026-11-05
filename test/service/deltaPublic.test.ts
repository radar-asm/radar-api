import { describe, expect, test } from "bun:test";
import { PostgresDeltaRepository } from "../../src/delta/deltaRepositorio";
import type { PostgresDatabase } from "../../infra/postgres";

describe("public delta analytics", (): void => {
  test("uses completed scans for target, scan, and change aggregates", async (): Promise<void> => {
    const queries: string[] = [];
    const database = {
      prepare: (
        query: string,
      ): {
        get: () => Promise<Record<string, number>>;
        all: () => Promise<[]>;
      } => ({
        get: async (): Promise<Record<string, number>> => {
          queries.push(query);
          return {
            totalTargets: 0,
            totalScans: 0,
            totalIps: 0,
            targetsWithCriticalPorts: 0,
            targetsWithInsecureHeaders: 0,
            targetsWithoutKnownIssues: 0,
            changesDetected: 0,
          };
        },
        all: async (): Promise<[]> => {
          queries.push(query);
          return [];
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresDeltaRepository(database);

    await repository.getDeltaGlobalAnalytics(true);

    expect(queries).toHaveLength(8);
    for (const query of queries.filter((statement): boolean =>
      statement.includes("latest_targets"),
    )) {
      expect(query).toContain("s.status = 'completed'");
    }
    for (const query of queries.filter((statement): boolean =>
      statement.includes("scan_changes"),
    )) {
      expect(query).toContain("s.status = 'completed'");
      expect(query).toContain("INNER JOIN scans s ON s.id = sc.scan_id");
    }
    expect(queries.find((query): boolean => query.includes('AS "totalScans"'))).toContain(
      "s.status = 'completed'",
    );
  });
});
