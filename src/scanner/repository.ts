import { Database } from "bun:sqlite";
import type { ASNIntel } from "../types";

export class SQLiteScanRepository {
  constructor(private db: Database) {
  }
  async saveUpdateByWebhook(
    scanId: number | bigint,
    target: any,
    priority: number,
    appStatus: number,
    isServerTrustful: boolean,
  ): Promise<void> {
    const existing = this.db
      .prepare("SELECT id FROM targets WHERE scan_id = ? AND host = ?")
      .get(Number(scanId), target.host) as { id: number } | undefined;

    if (existing) {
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
  async findTargetsByScanId(scanId: number) {
    const sql = `
    SELECT 
      id as targetId,
      scan_id as scanId,
      scan_status as status,
      host,
      ip,
      priority,
      webserver,
      status_code as statusCode,
      cdn,
      hsts,
      csp,
      xfo,
      nosniff
    FROM targets
    WHERE scan_id = $scanId
    ORDER BY priority DESC, host ASC;
  `;

    return this.db.query(sql).all({ $scanId: scanId }) as Array<{
      targetId: number;
      scanId: number;
      status: string;
      host: string;
      ip: string;
      priority: number;
      webserver: string | null;
      statusCode: number | null;
      cdn: number;
      hsts: number;
      csp: number;
      xfo: number;
      nosniff: number;
    }>;
  }

  async findTargetsMetadataByScanId(scanId: number): Promise<any[]> {
    return this.db
      .query(
        `
      SELECT 
        t.id as id,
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
    const country = data.country || null;
    const asname = data.asname || null;
    const region = data.regionName || null;
    const isCloud = data.hosting === true || (data as any).isCloud === true ? 1 : 0;
    const isProxy = (data as any).proxy === true ? 1 : 0;
    const reverse = data.reverse || null;

    console.log({ asn, asname, org, country, region, reverse, isProxy, isCloud, asn_owner });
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

  async getTargetBaseInfo(targetId: number) {
    const sql = `
    SELECT 
      id,
      host,
      ip,
      title,
      status_code as statusCode,
      webserver,          -- 🟢 FIX 1: Agregado webserver directo
      app_status as appStatus, -- 🟢 FIX 2: Agregado appStatus del scoring
      priority,
      cdn,
      root_domain as rootDomain,
      hsts,
      csp,
      xfo,
      nosniff
    FROM targets
    WHERE id = $targetId;
  `;
    return this.db.query(sql).get({ $targetId: targetId }) as any;
  }
  async getPortsByTarget(targetId: number) {
    const sql = `
    SELECT 
      port,
      service,
      version,
      protocol,
      transport
    FROM ports
    WHERE target_id = $targetId
    ORDER BY port ASC;
  `;
    return this.db.query(sql).all({ $targetId: targetId }) as Array<{
      port: number;
      service: string | null;
      version: string | null;
      protocol: number | null;
      transport: number | null;
    }>;
  }
  async getHttpStackByTarget(targetId: number) {
    const sql = `
    SELECT 
      name,
      version
    FROM http_stack
    WHERE target_id = $targetId
    ORDER BY name ASC;
  `;
    return this.db.query(sql).all({ $targetId: targetId }) as Array<{
      name: string;
      version: string | null;
    }>;
  }
  async getInfraByIp(ip: string) {
    const sql = `
    SELECT 
      asn,
      asn_owner as asnOwner,
      org,
      country,
      asname,
      region,
      isCloud,
      isProxy,   -- 🟢 Ahora sí existe en el disco física y legalmente
      reverse,   -- 🟢 Tu proxy reverso / reverse DNS
      last_updated as lastUpdated
    FROM infrastructure
    WHERE ip = $ip
    ORDER BY last_updated DESC LIMIT 1;
  `;
    return this.db.query(sql).get({ $ip: ip }) as any;
  }
  async getWhoisByRootDomain(rootDomain: string) {
    const sql = `
    SELECT 
      registrar,
      creationDate,
      expirationDate,
      nameServers,
      emails
    FROM whois_data
    WHERE root_domain = $rootDomain LIMIT 1;
  `;
    return this.db.query(sql).get({ $rootDomain: rootDomain }) as {
      registrar: string | null;
      creationDate: string | null;
      expirationDate: string | null;
      nameServers: string | null;
      emails: string | null;
    } | null;
  }
  async getRecentChangesByHost(host: string, limit: number = 5) {
    const sql = `
    SELECT 
      change_type as changeType,
      field_changed as fieldChanged,
      old_value as oldValue,
      new_value as newValue,
      created_at as createdAt
    FROM scan_changes
    WHERE host = $host
    ORDER BY created_at DESC 
    LIMIT $limit;
  `;
    return this.db.query(sql).all({ $host: host, $limit: limit }) as Array<{
      changeType: number;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>;
  }
  async getRelatedHostsByIp(ip: string, currentTargetId: number, limit: number = 10) {
    const sql = `
    SELECT 
      host
    FROM targets
    WHERE ip = $ip 
      AND id != $currentTargetId
    GROUP BY host
    LIMIT $limit;
  `;
    return this.db
      .query(sql)
      .all({ $ip: ip, $currentTargetId: currentTargetId, $limit: limit }) as Array<{
      host: string;
    }>;
  }
  async associateScanToCorporate(scanId: number, tenantId: number, orgId: number): Promise<void> {
    const sql = `
    UPDATE scans 
    SET tenant_id = ?, organization_id = ? 
    WHERE id = ? AND (tenant_id IS NULL OR organization_id IS NULL)
  `;
    this.db.prepare(sql).run(tenantId, orgId, scanId);
  }
}
