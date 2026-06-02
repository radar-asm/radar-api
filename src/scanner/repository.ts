import { Database } from "bun:sqlite";
import type { ASNIntel, Inteligence } from "../types";
import type { CustomDeltaRequest } from "./deltaContract";

export class SQLiteScanRepository {
  constructor(private db: Database) {
    (this.initSchema(), this.inspectAllTables());
  }

  private inspectAllTables() {
    const tables = ["infrastructure", "whois_data", "ports", "http_stack", "targets"];

    console.log("\n========================================");
    console.log("   RADIOGRAFÍA COMPLETA DE METADATOS   ");
    console.log("========================================");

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
    SELECT ip 
    FROM targets 
    WHERE scan_id = ? 
      AND ip IS NOT NULL 
      AND ip != '0.0.0.0' 
      AND ip != ''
    GROUP BY ip
  `;
    const rows = this.db.prepare(query).all(scanId) as { ip: string }[];
    return rows.map((row) => row.ip);
  }

  async propagateIpIntelligence(ip: string, data: ASNIntel): Promise<void> {
    const exists = this.db.prepare("SELECT 1 FROM infrastructure WHERE ip = ?").get(ip);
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
      WHERE ip = ?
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
          ip,
        );
    } else {
      const insertQuery = `
      INSERT INTO infrastructure (
        ip, asn, asn_owner, org, country, asname, region, hosting, isCloud, isProxy, reverse
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `;
      this.db
        .prepare(insertQuery)
        .run(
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

  async getCustomDeltaRelational(dto: CustomDeltaRequest) {
    let sql = `
    SELECT 
      t.id, 
      t.host, 
      t.ip, 
      t.status_code, 
      t.scan_id, 
      t.url, 
      t.title, 
      t.webserver,
      t.hsts, 
      t.csp, 
      t.xfo, 
      t.nosniff, 
      t.is_server_trustful, 
      t.app_status,
      i.asn, 
      i.org, 
      i.country, 
      i.isCloud, 
      i.isProxy
    FROM targets t
    LEFT JOIN infrastructure i ON t.ip = i.ip
    WHERE t.scan_id = ?
  `;

    const params: any[] = [dto.currentScanId];
    const f = dto.filters;

    if (f) {
      if (f.ports && f.ports.length > 0) {
        const marks = f.ports.map(() => "?").join(",");
        sql += ` AND EXISTS (SELECT 1 FROM ports p WHERE p.target_id = t.id AND p.port IN (${marks}))`;
        params.push(...f.ports);
      }

      if (f.webservers && f.webservers.length > 0) {
        const marks = f.webservers.map(() => "?").join(",");
        sql += ` AND t.webserver IN (${marks})`;
        params.push(...f.webservers); // Push de los nombres de los servidores
      }

      if (f.app_status && f.app_status.length > 0) {
        const marks = f.app_status.map(() => "?").join(",");
        sql += ` AND t.app_status IN (${marks})`;
        params.push(...f.app_status);
      }

      if (f.missing_headers && f.missing_headers.length > 0) {
        f.missing_headers.forEach((header) => {
          sql += ` AND t.${header} = 0`;
        });
      }

      if (f.infrastructure) {
        if (f.infrastructure.isCloud !== undefined) {
          sql += ` AND i.isCloud = ?`;
          params.push(f.infrastructure.isCloud ? 1 : 0);
        }
        if (f.infrastructure.isProxy !== undefined) {
          sql += ` AND i.isProxy = ?`;
          params.push(f.infrastructure.isProxy ? 1 : 0);
        }
      }
    }
    return this.db.prepare(sql).all(...params);
  }
}
