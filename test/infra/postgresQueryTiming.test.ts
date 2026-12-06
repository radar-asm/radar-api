import { describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";

describe("Postgres query timing scopes", () => {
  test("records a scope summary without logging query parameter values", async () => {
    const database = new PostgresDatabase(
      "postgres://postgres:postgres@127.0.0.1:5432/radar_test",
    );
    const originalInfo = console.info;
    const messages: unknown[][] = [];
    console.info = (...args: unknown[]): void => {
      messages.push(args);
    };

    try {
      const result = await database.withQueryTiming("webhook.saveTarget", async () => "saved");

      expect(result).toBe("saved");
      const summary = messages.find((entry) => entry[0] === "[POSTGRES SCOPE TIMING]")?.[1];
      expect(summary).toMatchObject({
        scope: "webhook.saveTarget",
        outcome: "success",
        queryCount: 0,
        sqlDurationMs: 0,
        slowQueryCount: 0,
      });
    } finally {
      console.info = originalInfo;
      await database.close();
    }
  });
});
