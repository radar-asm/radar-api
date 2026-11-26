import { AsyncLocalStorage } from "node:async_hooks";
import postgres from "postgres";

type Executor = Pick<ReturnType<typeof postgres>, "unsafe">;
export type QueryRow = Record<string, unknown>;
type QueryResult = QueryRow[] & { count: number };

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
    return (await executor.unsafe(bound.statement, bound.values as never[])) as QueryResult;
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
