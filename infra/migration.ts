import type { PostgresDatabase } from "./postgres";
import { closedSchemaTables } from './schema';
export class DatabaseMigrator {
  constructor(private db: PostgresDatabase) { }

  public async runAll(): Promise<void> {
    console.log("[DB] Aplicando esquema PostgreSQL...");
    await this.db.transaction(async (): Promise<void> => {
      await this.db.exec(closedSchemaTables);
      await this.db.exec(`
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS user_id INTEGER;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS action INTEGER DEFAULT 0;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS whois_raw TEXT;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS analysis_phase INTEGER DEFAULT 0;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS analysis_state TEXT DEFAULT 'partial';
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS analysis_confidence TEXT DEFAULT 'low';
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS evidence_json TEXT;
        ALTER TABLE infrastructure ADD COLUMN IF NOT EXISTS ip_api_enriched SMALLINT DEFAULT 0;
        ALTER TABLE infrastructure ADD COLUMN IF NOT EXISTS ip_api_enriched_at TIMESTAMP;

        -- Permitir nulos en los headers de seguridad si ya existían con default 0
        ALTER TABLE targets ALTER COLUMN hsts DROP DEFAULT;
        ALTER TABLE targets ALTER COLUMN csp DROP DEFAULT;
        ALTER TABLE targets ALTER COLUMN xfo DROP DEFAULT;
        ALTER TABLE targets ALTER COLUMN nosniff DROP DEFAULT;
        
        -- Migrador de Is cloud y Is Proxy, para que acepte nulos
        ALTER TABLE infrastructure ALTER COLUMN hosting DROP DEFAULT;
        ALTER TABLE infrastructure ALTER COLUMN iscloud DROP DEFAULT;
        ALTER TABLE infrastructure ALTER COLUMN isproxy DROP DEFAULT;
      `);
    });
    console.log("[DB] Esquema PostgreSQL aplicado.");
  }
}
