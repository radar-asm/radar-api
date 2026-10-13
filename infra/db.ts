import { DatabaseMigrator } from "./migration";
import { PostgresDatabase } from "./postgres";

const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  throw new Error("DATABASE_URL es obligatorio para iniciar la API con PostgreSQL.");
}

export const db = new PostgresDatabase(connectionString);

export async function initializeDatabase(): Promise<void> {
  await new DatabaseMigrator(db).runAll();
}
