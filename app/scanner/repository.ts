import { Database } from "bun:sqlite";
import type { Inteligence } from "../types";

export class SQLiteScanRepository {
  constructor(private db: Database) {this.initSchema()}

private initSchema() {
  const columns = [
    { name: "priority", type: "INTEGER DEFAULT 0" },
    { name: "infra_type",type:"INTEGER DEFAULT 0"},
    { name: "app_status", type: "INTEGER DEFAULT 0" },
    { name: "is_server_trustful", type: "INTEGER DEFAULT 1" },
    { name: "asname", type: "TEXT" },
    { name: "country", type: "TEXT" },
    { name: "hosting", type: "INTEGER DEFAULT 0" },
    { name: "proxy", type: "INTEGER DEFAULT 0" },
    { name: "reverse_proxy", type: "TEXT" },
    { name: "query",type:"TEXT"},
    { name: "as",type:"TEXT"},
    { name: "org",type:"TEXT"},
    { name: "regionName",type:"TEXT"},
  ];

   try {
    const existingColumnsRows = this.db.prepare("PRAGMA table_info(targets);").all() as { name: string }[];
    const existingColumns = new Set(existingColumnsRows.map(col => col.name.toLowerCase()));

    columns.forEach(col => {
      if (!existingColumns.has(col.name.toLowerCase())) {
        try {
          this.db.run(`ALTER TABLE targets ADD COLUMN "${col.name}" ${col.type};`);
          console.log(`[DB MIGRATION] Columna añadida con éxito: ${col.name}`);
        } catch (alterError) {
          console.error(`[DB MIGRATION] Error al añadir columna ${col.name}:`, alterError);
        }
      }
    });
  } catch (schemaError) {
    console.error("[DB MIGRATION] Error crítico leyendo el PRAGMA de la tabla targets:", schemaError);
  } 
}


async saveUpdateByWebhook(
  scanId: number | bigint, 
  target: any, 
  priority: number, 
  appStatus: number, 
  isServerTrustful: boolean
): Promise<void> {
  // 1. Buscamos la fila exacta usando la clave compuesta del escaneo (scan_id + host)
  const existing = this.db.prepare(
    "SELECT id FROM targets WHERE scan_id = ? AND host = ?"
  ).get(Number(scanId), target.host) as { id: number } | undefined;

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

    this.db.prepare(updateQuery).run(
      priority,
      appStatus,
      isServerTrustful ? 1 : 0,
      existing.id
    );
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
      isServerTrustful ? 1 : 0
    );
  }
}
  async findLastScanByTarget(target: string) {
    return this.db.query(`
      SELECT id as scanId, target_root as targetRoot, created_at as createdAt
      FROM scans 
      WHERE target_root = $target
      ORDER BY created_at DESC LIMIT 1
    `).get({ $target: target }) as { scanId: number; targetRoot: string; createdAt: string } | null;
  }

  async findTargetsMetadataByScanId(scanId: number): Promise<any[]> {
    return this.db.query(`
      SELECT 
        t.scan_id as scanId, t.host as target, t.ip, t.scan_status as status,
        t.priority, t.webserver, t.hsts, t.csp, t.xfo, t.nosniff,
        COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as open_ports_raw,
        COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as http_stack_raw
      FROM targets t
      WHERE t.scan_id = $scanId
    `).all({ $scanId: scanId }) as any[];
  }

  async countAssetsInPreviousScan(target: string, currentScanId: number): Promise<number> {
    const previousScan = this.db.query(`
      SELECT id FROM scans WHERE target_root = $target AND id < $currentScanId
      ORDER BY created_at DESC LIMIT 1
    `).get({ $target: target, $currentScanId: currentScanId }) as { id: number } | null;

    if (!previousScan) return 0;

    const countRow = this.db.query(`SELECT COUNT(*) as count FROM targets WHERE scan_id = $prevId`)
      .get({ $prevId: previousScan.id }) as { count: number };
      
    return countRow?.count || 0;
  }

async getUnenrichedUniqueIps(scanId: number): Promise<string[]> {
  const query = `
    SELECT query as ip 
    FROM targets 
    WHERE scan_id = ? 
      AND query IS NOT NULL 
      AND query != '0.0.0.0' 
      AND query != ''
      AND asname IS NULL
    GROUP BY query
  `;
  
  const rows = this.db.prepare(query).all(scanId) as { ip: string }[];
  return rows.map(row => row.ip);
}
async propagateIpIntelligence(scanId: number, ip: string, data: Inteligence): Promise<void> {
  const query = `
    UPDATE targets 
    SET 
      hosting = ?, 
      proxy = ?, 
      reverse_proxy = ?, 
      asname = ?, 
      [as] = ?, -- Escapado entre corchetes por palabra reservada
      org = ?, 
      regionName = ?, 
      infra_type = ? -- Podemos usar esto para marcar que ya fue procesado externamente
    WHERE scan_id = ? AND query = ?
  `;

  this.db.prepare(query).run(
    data.hosting ? 1 : 0,
    data.proxy ? 1 : 0,
    data.reverse || null,
    data.asname || null,
    data.as || null,
    data.org || null,
    data.regionName || null,
    1, // infra_type = 1 significa enriquecido por ip-api
    scanId,
    ip
  );
}
}
