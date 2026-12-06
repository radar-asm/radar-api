import { AsyncLocalStorage } from "node:async_hooks";
import postgres from "postgres";

type Executor = Pick<ReturnType<typeof postgres>, "unsafe">;
export type QueryRow = Record<string, unknown>;
type QueryResult = QueryRow[] & { count: number };

type QueryTimingContext = {
  scope: string;
  queryCount: number;
  totalQueryMs: number;
  slowQueryCount: number;
  slowestQueryMs: number;
  slowestOperation: string | null;
  slowestStatement: string | null;
};

const SLOW_QUERY_THRESHOLD_MS = 25;

function bindParameters(
  statement: string,
  parameters: unknown[],
): { statement: string; values: unknown[] } {
  if (parameters.length === 1 && parameters[0] !== null && typeof parameters[0] === "object") {
    const namedParameters = parameters[0] as Record<string, unknown>;
    const values: unknown[] = [];
    const indexes = new Map<string, number>();
    const boundStatement = statement.replace(
      /\$([a-zA-Z_][a-zA-Z0-9_]*)/g,
      (match, name: string): string => {
        const key = `$${name}`;
        if (!(key in namedParameters)) return match;
        let index = indexes.get(key);
        if (index === undefined) {
          values.push(namedParameters[key]);
          index = values.length;
          indexes.set(key, index);
        }
        return `$${index}`;
      },
    );
    return { statement: boundStatement, values };
  }

  let index = 0;
  return {
    statement: statement.replace(/\?/g, (): string => `$${++index}`),
    values: parameters,
  };
}

class PostgresStatement {
  constructor(
    private readonly database: PostgresDatabase,
    private readonly statement: string,
  ) {}

  async get<T = QueryRow>(...parameters: unknown[]): Promise<T | undefined> {
    const result = await this.database.execute(this.statement, parameters);
    return result[0] as unknown as T | undefined;
  }

  async all<T = QueryRow>(...parameters: unknown[]): Promise<T[]> {
    const result = await this.database.execute(this.statement, parameters);
    return result as unknown as T[];
  }

  async run(...parameters: unknown[]): Promise<{ changes: number }> {
    const result = await this.database.execute(this.statement, parameters);
    return { changes: result.count };
  }
}

export class PostgresDatabase {
  private readonly client: ReturnType<typeof postgres>;
  private readonly transactionContext = new AsyncLocalStorage<Executor>();
  private readonly queryTimingContext = new AsyncLocalStorage<QueryTimingContext>();

  constructor(connectionString: string) {
    this.client = postgres(connectionString, {
      max: Number(process.env.DATABASE_POOL_SIZE || 10),
      idle_timeout: 20,
      connect_timeout: 15,
      onnotice: (): void => {},
      transform: {
        value: {
          from: (value: unknown): unknown => (value instanceof Date ? value.toISOString() : value),
        },
      },
    });
  }

  prepare(statement: string): PostgresStatement {
    return new PostgresStatement(this, statement);
  }

  query(statement: string): PostgresStatement {
    return this.prepare(statement);
  }

  async execute(statement: string, parameters: unknown[] = []): Promise<QueryResult> {
    const bound = bindParameters(statement, parameters);
    const executor = this.transactionContext.getStore() ?? this.client;
    const timing = this.queryTimingContext.getStore();
    const startedAt = timing ? performance.now() : 0;

    try {
      const result = (await executor.unsafe(
        bound.statement,
        bound.values as never[],
      )) as QueryResult;
      if (timing) this.recordQueryTiming(timing, bound.statement, performance.now() - startedAt);
      return result;
    } catch (error) {
      if (timing) this.recordQueryTiming(timing, bound.statement, performance.now() - startedAt);
      throw error;
    }
  }

  async withQueryTiming<T>(scope: string, callback: () => Promise<T>): Promise<T> {
    const timing: QueryTimingContext = {
      scope,
      queryCount: 0,
      totalQueryMs: 0,
      slowQueryCount: 0,
      slowestQueryMs: 0,
      slowestOperation: null,
      slowestStatement: null,
    };
    const startedAt = performance.now();

    return this.queryTimingContext.run(timing, async () => {
      let outcome: "success" | "error" = "success";
      try {
        return await callback();
      } catch (error) {
        outcome = "error";
        throw error;
      } finally {
        console.info("[POSTGRES SCOPE TIMING]", {
          scope,
          outcome,
          durationMs: this.roundDuration(performance.now() - startedAt),
          sqlDurationMs: this.roundDuration(timing.totalQueryMs),
          queryCount: timing.queryCount,
          slowQueryCount: timing.slowQueryCount,
          slowestQueryMs: this.roundDuration(timing.slowestQueryMs),
          slowestOperation: timing.slowestOperation,
          slowestStatement: timing.slowestStatement,
        });
      }
    });
  }

  private recordQueryTiming(
    timing: QueryTimingContext,
    statement: string,
    durationMs: number,
  ): void {
    const roundedDuration = this.roundDuration(durationMs);
    const normalizedStatement = statement.replace(/\\s+/g, " ").trim().slice(0, 240);
    const operation = normalizedStatement.match(/^[a-z]+/i)?.[0]?.toUpperCase() ?? "UNKNOWN";

    timing.queryCount += 1;
    timing.totalQueryMs += durationMs;

    if (durationMs > timing.slowestQueryMs) {
      timing.slowestQueryMs = durationMs;
      timing.slowestOperation = operation;
      timing.slowestStatement = normalizedStatement;
    }

    if (durationMs >= SLOW_QUERY_THRESHOLD_MS) {
      timing.slowQueryCount += 1;
      console.warn("[POSTGRES SLOW QUERY]", {
        scope: timing.scope,
        durationMs: roundedDuration,
        operation,
        statement: normalizedStatement,
      });
    }
  }

  private roundDuration(durationMs: number): number {
    return Math.round(durationMs * 100) / 100;
  }

  async exec(statements: string): Promise<void> {
    for (const statement of statements
      .split(";")
      .map((part): string => part.trim())
      .filter((part): boolean => Boolean(part))) {
      await this.execute(statement);
    }
  }

  async transaction<T>(callback: () => Promise<T> | T): Promise<T> {
    return (await this.client.begin(
      async (transaction): Promise<T> => this.transactionContext.run(transaction, callback),
    )) as T;
  }

  async close(): Promise<void> {
    await this.client.end();
  }
}
