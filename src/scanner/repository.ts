import { Database } from "bun:sqlite";
import { closedSchemaTables } from "../../infra/schema";
import type { ASNIntel } from "../types";

export class SQLiteScanRepository {
  constructor(private db: Database) {
    (this.ensureClosedSchema(), this.initSchema(), this.inspectAllTables());
  }
  private ensureClosedSchema() {
    try {
      // SQLite es seguro: si la tabla ya existe, 'IF NOT EXISTS' la ignora silenciosamente
      this.db.run(closedSchemaTables);
      console.log("[API DB] Tabla 'scan_changes' e índices verificados con éxito.");
    } catch (e) {
      console.error("[API DB ERROR] No se pudo crear la infraestructura del Delta:", e);
    }
  }
  private inspectAllTables() {
    const tables = [
      "infrastructure",
      "whois_data",
      "ports",
      "http_stack",
      "targets",
      "scan_changes",
    ];

    tables.forEach((tableName) => {
      try {
        const rows = this.db.prepare(`PRAGMA table_info(${tableName});`).all() as {
          name: string;
          type: string;
        }[];
        console.log(`\n📋 COLUMNAS EN '${tableName}':`);
        if (rows.length === 0) {
          console.log("  [!] La tabla está vacía o no existe en este contexto.");
        }
        rows.forEach((col) => console.log(`  - ${col.name} (${col.type})`));
      } catch (e) {
        console.error(`Error leyendo metadatos de ${tableName}:`, e);
      }
    });
    console.log("\n========================================\n");
  }
  private initSchema() {
    const targetAnalyticsColumns = [
      { name: "priority", type: "INTEGER DEFAULT 0" },
      { name: "app_status", type: "INTEGER DEFAULT 0" },
      { name: "is_server_trustful", type: "INTEGER DEFAULT 1" },
    ];

    try {
      const existingColumnsRows = this.db.prepare("PRAGMA table_info(targets);").all() as {
        name: string;
      }[];
      const existingColumns = new Set(existingColumnsRows.map((col) => col.name.toLowerCase()));

      targetAnalyticsColumns.forEach((col) => {
        if (!existingColumns.has(col.name.toLowerCase())) {
          this.db.run(`ALTER TABLE targets ADD COLUMN "${col.name}" ${col.type};`);
          console.log(`[DB MIGRATION] Métrica analítica acoplada a targets: ${col.name}`);
        }
      });
    } catch (schemaError) {
      console.error(
        "[DB MIGRATION] Error crítico inicializando metadatos analíticos:",
        schemaError,
      );
    }
  }

  async saveUpdateByWebhook(
    scanId: number | bigint,
    target: any,
    priority: number,
    appStatus: number,
    isServerTrustful: boolean,
  ): Promise<void> {
    // 1. Buscamos la fila exacta usando la clave compuesta del escaneo (scan_id + host)
    const existing = this.db
      .prepare("SELECT id FROM targets WHERE scan_id = ? AND host = ?")
      .get(Number(scanId), target.host) as { id: number } | undefined;

    if (existing) {
      // 2. UPDATE QUIRÚRGICO: Solo inyectamos la inteligencia que calcula el backend.
      // Quitamos 'created_at', 'http_intel' y 'open_ports' para no pisar el trabajo del CLI.
      const updateQuery = `
      UPDATE targets 
      SET 
        priority = ?, 
        app_status = ?, 
        is_server_trustful = ?
      WHERE id = ?
    `;

      this.db.prepare(updateQuery).run(priority, appStatus, isServerTrustful ? 1 : 0, existing.id);
    } else {
      // 3. FALLBACK DEFENSIVO: Si por una cuestión de condiciones de carrera del stream
      // el backend procesa el webhook antes de que el CLI termine de hacer su INSERT local,
      // creamos la fila base con los slots mínimos indexables.
      const insertQuery = `
      INSERT INTO targets (
        scan_id, host, query, priority, app_status, is_server_trustful, infra_type
      ) VALUES (?, ?, ?, ?, ?, ?, 0)
    `;

      this.db.prepare(insertQuery).run(
        Number(scanId),
        target.host,
        target.ip || "0.0.0.0", // Guardamos el IP en 'query' que es donde lo va a buscar ip-api al cierre
        priority,
        appStatus,
        isServerTrustful ? 1 : 0,
      );
    }
  }
  async findLastScanByTarget(target: string) {
    return this.db
      .query(
        `
      SELECT id as scanId, target_root as targetRoot, created_at as createdAt
      FROM scans 
      WHERE target_root = $target
      ORDER BY created_at DESC LIMIT 1
    `,
      )
      .get({ $target: target }) as { scanId: number; targetRoot: string; createdAt: string } | null;
  }

  async findTargetsMetadataByScanId(scanId: number): Promise<any[]> {
    return this.db
      .query(
        `
      SELECT 
        t.scan_id as scanId, t.host as target, t.ip, t.scan_status as status,
        t.priority, t.webserver, t.hsts, t.csp, t.xfo, t.nosniff,
        COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as open_ports_raw,
        COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as http_stack_raw
      FROM targets t
      WHERE t.scan_id = $scanId
    `,
      )
      .all({ $scanId: scanId }) as any[];
  }

  async countAssetsInPreviousScan(target: string, currentScanId: number): Promise<number> {
    const previousScan = this.db
      .query(
        `
      SELECT id FROM scans WHERE target_root = $target AND id < $currentScanId
      ORDER BY created_at DESC LIMIT 1
    `,
      )
      .get({ $target: target, $currentScanId: currentScanId }) as { id: number } | null;

    if (!previousScan) return 0;

    const countRow = this.db
      .query(`SELECT COUNT(*) as count FROM targets WHERE scan_id = $prevId`)
      .get({ $prevId: previousScan.id }) as { count: number };

    return countRow?.count || 0;
  }

  async getUnenrichedUniqueIps(scanId: number): Promise<string[]> {
    const query = `
      SELECT t.ip 
      FROM targets t
      LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE t.scan_id = ? 
        AND t.ip IS NOT NULL 
        AND t.ip != '0.0.0.0' 
        AND t.ip != ''
        AND i.ip IS NULL
      GROUP BY t.ip
    `;
    const rows = this.db.prepare(query).all(scanId) as { ip: string }[];
    return rows.map((row) => row.ip);
  }

  async propagateIpIntelligence(scanId: number, ip: string, data: ASNIntel): Promise<void> {
    // Comprobamos si ya procesamos esta IP EN ESTE ESCANEO ESPECÍFICO
    const exists = this.db
      .prepare("SELECT 1 FROM infrastructure WHERE scan_id = ? AND ip = ?")
      .get(scanId, ip);

    const asn = data.as || null;
    const asn_owner = data.asname || null;
    const org = data.org || null;
    const country = data.country || data.regionName || null;
    const asname = data.asname || null;
    const region = data.regionName || null;
    const isCloud = data.hosting === true || (data as any).isCloud === true ? 1 : 0;
    const isProxy = (data as any).proxy === true ? 1 : 0;
    const reverse = data.reverse || null;

    if (exists) {
      const updateQuery = `
      UPDATE infrastructure 
      SET asn = ?, asn_owner = ?, org = ?, country = ?, asname = ?, region = ?, hosting = ?, isCloud = ?, isProxy = ?, reverse = ?, last_updated = CURRENT_TIMESTAMP
      WHERE scan_id = ? AND ip = ?
    `;
      this.db
        .prepare(updateQuery)
        .run(
          asn,
          asn_owner,
          org,
          country,
          asname,
          region,
          data.hosting ? 1 : 0,
          isCloud,
          isProxy,
          reverse,
          scanId,
          ip,
        );
    } else {
      const insertQuery = `
      INSERT INTO infrastructure (
        scan_id, ip, asn, asn_owner, org, country, asname, region, hosting, isCloud, isProxy, reverse
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `;
      this.db
        .prepare(insertQuery)
        .run(
          scanId,
          ip,
          asn,
          asn_owner,
          org,
          country,
          asname,
          region,
          data.hosting ? 1 : 0,
          isCloud,
          isProxy,
          reverse,
        );
    }
  }
  async saveChangeLog(
    scanId: number,
    host: string,
    changeType: "ADDED" | "REMOVED" | "MUTATION",
    field: string | null,
    oldVal: string | null,
    newVal: string | null,
  ): Promise<void> {
    const sql = `
    INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value)
    VALUES (?, ?, ?, ?, ?, ?)
  `;
    this.db.prepare(sql).run(scanId, host, changeType, field, oldVal, newVal);
  }

  // 2. Traer todos los cambios de un escaneo para alimentar al Front de forma directa
  async getChangesByScanId(scanId: number): Promise<any[]> {
    return this.db
      .prepare(
        `
    SELECT host, change_type as changeType, field_changed as field, old_value as oldValue, new_value as newValue, created_at as createdAt
    FROM scan_changes
    WHERE scan_id = ?
    ORDER BY id ASC
  `,
      )
      .all(scanId) as any[];
  }
  async getRecentScansHistory(limit: number = 5): Promise<any[]> {
    const query = `
    SELECT 
      s.id,
      s.created_at as createdAt,
      COUNT(CASE WHEN sc.change_type = 1 THEN 1 END) as added,
      COUNT(CASE WHEN sc.change_type = 2 THEN 1 END) as removed,
      COUNT(CASE WHEN sc.change_type = 3 THEN 1 END) as mutated
    FROM scans s
    LEFT JOIN scan_changes sc ON s.id = sc.scan_id
    GROUP BY s.id
    ORDER BY s.created_at DESC
    LIMIT ?;
  `;

    return this.db.query(query).all(limit);
  }
}
