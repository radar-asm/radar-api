import { describe, expect, test } from "bun:test";
import type { PostgresDatabase } from "../../infra/postgres";
import { PostgresOrganizationRepository } from "../../src/organizations/repository";

describe("pending invitation uniqueness", (): void => {
  test("locks and rejects a duplicate pending invitation without inserting another row", async (): Promise<void> => {
    const queries: string[] = [];
    const database = {
      transaction: <T>(callback: () => Promise<T>): Promise<T> => callback(),
      prepare: (
        query: string,
      ): {
        get: (...parameters: unknown[]) => Promise<{ id: number } | undefined>;
      } => ({
        get: (...parameters: unknown[]): Promise<{ id: number } | undefined> => {
          queries.push(query);
          if (query.includes("SELECT id FROM invitations")) {
            expect(parameters).toEqual([1, 10, "user@example.com"]);
            return Promise.resolve({ id: 8 });
          }
          return Promise.resolve(undefined);
        },
      }),
    } as unknown as PostgresDatabase;
    const repository = new PostgresOrganizationRepository(database);

    const result = await repository.createInvitation(
      1,
      10,
      " User@Example.com ",
      "new-token",
      "viewer",
      42,
      null,
    );

    expect(result).toBeNull();
    expect(queries.some((query): boolean => query.includes("pg_advisory_xact_lock"))).toBe(true);
    expect(queries.some((query): boolean => query.includes("INSERT INTO invitations"))).toBe(false);
  });
});
