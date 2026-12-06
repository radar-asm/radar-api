import type { PostgresDatabase } from "./postgres";
import { closedSchemaTables } from "./schema";
export class DatabaseMigrator {
  constructor(private db: PostgresDatabase) {}

  public async runAll(): Promise<void> {
    console.log("[DB] Aplicando esquema PostgreSQL...");
    await this.db.transaction(async (): Promise<void> => {
      await this.db.exec(closedSchemaTables);
      await this.db.exec(`
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS user_id INTEGER;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS finalization_requested_at TIMESTAMP;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS finalization_claimed_at TIMESTAMP;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS finalization_retry_at TIMESTAMP;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS finalization_attempts INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS finalization_payload JSONB;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS delta_attempted_at TIMESTAMP;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS terminal_event_emitted_at TIMESTAMP;
        ALTER TABLE scans ADD COLUMN IF NOT EXISTS failure_reason TEXT;
        CREATE INDEX IF NOT EXISTS idx_scans_recovery_queue
          ON scans (finalization_requested_at, finalization_retry_at)
          WHERE status IN ('running', 'completed');
        CREATE INDEX IF NOT EXISTS idx_scans_activity_timeout
          ON scans (last_activity_at)
          WHERE status = 'running' AND finalization_requested_at IS NULL;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS action INTEGER DEFAULT 0;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS whois_raw TEXT;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS analysis_phase INTEGER DEFAULT 0;
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS analysis_state TEXT DEFAULT 'partial';
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS analysis_confidence TEXT DEFAULT 'low';
        ALTER TABLE targets ADD COLUMN IF NOT EXISTS evidence_json TEXT;
        ALTER TABLE infrastructure ADD COLUMN IF NOT EXISTS ip_api_enriched SMALLINT DEFAULT 0;
        ALTER TABLE infrastructure ADD COLUMN IF NOT EXISTS ip_api_enriched_at TIMESTAMP;

        CREATE TABLE IF NOT EXISTS webhook_event_receipts (
          event_id TEXT PRIMARY KEY,
          received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
          tenant_id INTEGER,
          organization_id INTEGER,
          scan_id INTEGER,
          payload JSONB,
          status TEXT NOT NULL DEFAULT 'processed',
          attempts INTEGER NOT NULL DEFAULT 0,
          retry_at TIMESTAMP,
          locked_until TIMESTAMP,
          last_error TEXT,
          processed_at TIMESTAMP
        );
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS tenant_id INTEGER;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS organization_id INTEGER;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS scan_id INTEGER;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS payload JSONB;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'processed';
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS retry_at TIMESTAMP;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS last_error TEXT;
        ALTER TABLE webhook_event_receipts ADD COLUMN IF NOT EXISTS processed_at TIMESTAMP;
        CREATE INDEX IF NOT EXISTS idx_webhook_event_receipts_received_at
          ON webhook_event_receipts (received_at);
        CREATE INDEX IF NOT EXISTS idx_webhook_event_queue_ready
          ON webhook_event_receipts (status, retry_at, received_at)
          WHERE status IN ('pending', 'processing');

        -- Tenant público de demo (sesiones de invitado de solo lectura). Como máximo uno.
        ALTER TABLE tenants ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_single_demo ON tenants (is_demo) WHERE is_demo;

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
