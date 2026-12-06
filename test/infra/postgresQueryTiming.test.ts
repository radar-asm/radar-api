import { describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";

describe("Postgres query timing scopes", () => {
  test("records SQL duration without logging bound parameter values", async () => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL is required for PostgreSQL timing tests.");
    }

    const database = new PostgresDatabase(connectionString);
    const originalInfo = console.info;
    const originalWarn = console.warn;
    const messages: unknown[][] = [];
    const capture = (...args: unknown[]): void => {
      messages.push(args);
    };
    console.info = capture;
    console.warn = capture;

    try {
      const result = await database.withQueryTiming("webhook.saveTarget", () =>
        database.prepare("SELECT $1::text AS value").get<{ value: string }>("sensitive-value"),
      );

      expect(result?.value).toBe("sensitive-value");
      const summary = messages.find((entry) => entry[0] === "[POSTGRES SCOPE TIMING]")?.[1];
      expect(summary).toMatchObject({
        scope: "webhook.saveTarget",
        outcome: "success",
        queryCount: 1,
        slowestOperation: "SELECT",
      });
      expect(JSON.stringify(messages)).not.toContain("sensitive-value");
    } finally {
      console.info = originalInfo;
      console.warn = originalWarn;
      await database.close();
    }
  });
});
