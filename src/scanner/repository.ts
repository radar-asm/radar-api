import { Database } from "bun:sqlite";
import type { ASNIntel } from "../types";

export class SQLiteScanRepository {
  constructor(private db: Database) {}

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

    const trustfulValue = isServerTrustful ? 1 : 0;

    if (existing) {
      const updateQuery = `
        UPDATE targets 
        SET 
          priority = ?, 
          app_status = ?, 
          is_server_trustful = ?
        WHERE id = ?
      `;
      this.db.prepare(updateQuery).run(priority, appStatus, trustfulValue, existing.id);
    } else {
      const insertQuery = `
        INSERT INTO targets (
          scan_id, host, query, priority, app_status, is_server_trustful, infra_type
        ) VALUES (?, ?, ?, ?, ?, ?, 0)
      `;
      this.db.prepare(insertQuery).run(
        Number(scanId),
        target.host,
        target.ip || "0.0.0.0",
        priority,
        appStatus,
        trustfulValue,
      );
    }
  }

  async findLastScanByTarget(target: string, tenantId: number) {
    const query = `
      SELECT id as scanId, target_root as targetRoot, created_at as createdAt
      FROM scans 
      WHERE target_root = $target AND tenant_id = $tenantId
      ORDER BY created_at DESC LIMIT 1
    `;
    return this.db.query(query).get({ $target: target, $tenantId: tenantId }) as {
      scanId: number;
      targetRoot: string;
      createdAt: string;
    } | null;
  }

  async findTargetsByScanId(scanId: number, tenantId: number) {
    const sql = `
      SELECT 
        t.id as targetId,
        t.scan_id as scanId,
        t.scan_status as status,
        t.host, t.ip, t.priority, t.webserver,
        t.status_code as statusCode, t.cdn, t.hsts, t.csp, t.xfo, t.nosniff
      FROM targets t
      INNER JOIN scans s ON t.scan_id = s.id
      WHERE t.scan_id = $scanId AND s.tenant_id = $tenantId
      ORDER BY t.priority DESC, t.host ASC;
    `;

    return this.db.query(sql).all({ $scanId: scanId, $tenantId: tenantId }) as Array<any>;
  }

  async findTargetsMetadataByScanId(scanId: number, tenantId: number): Promise<any[]> {
    const query = `
        SELECT 
          t.id as id,
          t.scan_id as scanId, t.host as target, t.ip, t.scan_status as status,
          t.priority, t.webserver, t.hsts, t.csp, t.xfo, t.nosniff,
          COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as open_ports_raw,
          COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as http_stack_raw
        FROM targets t
        INNER JOIN scans s ON t.scan_id = s.id
        WHERE t.scan_id = $scanId AND s.tenant_id = $tenantId
    `;

    return this.db.query(query).all({ $scanId: scanId, $tenantId: tenantId }) as any[];
  }

  async countAssetsInPreviousScan(
    target: string,
    currentScanId: number,
    tenantId: number,
  ): Promise<number> {
    const query = `
        SELECT id FROM scans 
        WHERE target_root = $target AND id < $currentScanId AND tenant_id = $tenantId
        ORDER BY created_at DESC LIMIT 1
      `;
    const previousScan = this.db
      .query(query)
      .get({ $target: target, $currentScanId: currentScanId, $tenantId: tenantId }) as {
      id: number;
    } | null;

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

    if (exists) {
      const updateQuery = `
        UPDATE infrastructure 
        SET asn = ?, asn_owner = ?, org = ?, country = ?, asname = ?, region = ?, hosting = ?, isCloud = ?, isProxy = ?, reverse = ?, last_updated = CURRENT_TIMESTAMP
        WHERE scan_id = ? AND ip = ?
      `;
      this.db
        .prepare(updateQuery)
        .run(asn, asn_owner, org, country, asname, region, data.hosting ? 1 : 0, isCloud, isProxy, reverse, scanId, ip);
    } else {
      const insertQuery = `
        INSERT INTO infrastructure (
          scan_id, ip, asn, asn_owner, org, country, asname, region, hosting, isCloud, isProxy, reverse
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `;
      this.db
        .prepare(insertQuery)
        .run(scanId, ip, asn, asn_owner, org, country, asname, region, data.hosting ? 1 : 0, isCloud, isProxy, reverse);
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
    const typeMap = { ADDED: 1, REMOVED: 2, MUTATION: 3 };
    const numericType = typeMap[changeType] || 1;

    const sql = `
      INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value)
      VALUES (?, ?, ?, ?, ?, ?)
    `;
    this.db.prepare(sql).run(scanId, host, numericType, field, oldVal, newVal);
  }

  async getChangesByScanId(scanId: number, tenantId: number): Promise<any[]> {
    const query = `
        SELECT sc.host, sc.change_type as changeType, sc.field_changed as field, sc.old_value as oldValue, sc.new_value as newValue, sc.created_at as createdAt
        FROM scan_changes sc
        INNER JOIN scans s ON sc.scan_id = s.id
        WHERE sc.scan_id = ? AND s.tenant_id = ?
        ORDER BY sc.id ASC
    `;
    return this.db.prepare(query).all(scanId, tenantId) as any[];
  }

  async getRecentScansHistory(tenantId: number, limit: number = 5): Promise<any[]> {
    const query = `
      SELECT 
        s.id,
        s.created_at as createdAt,
        COUNT(CASE WHEN sc.change_type = 1 THEN 1 END) as added,
        COUNT(CASE WHEN sc.change_type = 2 THEN 1 END) as removed,
        COUNT(CASE WHEN sc.change_type = 3 THEN 1 END) as mutated
      FROM scans s
      LEFT JOIN scan_changes sc ON s.id = sc.scan_id
      WHERE s.tenant_id = $tenantId
      GROUP BY s.id, s.created_at
      ORDER BY s.created_at DESC
      LIMIT $limit;
    `;

    return this.db.query(query).all({ $tenantId: tenantId, $limit: limit }) as any[];
  }

  async getTargetBaseInfo(targetId: number, tenantId: number) {
    const sql = `
      SELECT 
        t.id, t.host, t.ip, t.title, t.status_code as statusCode, t.webserver,
        t.app_status as appStatus, t.priority, t.cdn, t.root_domain as rootDomain,
        t.hsts, t.csp, t.xfo, t.nosniff
      FROM targets t
      INNER JOIN scans s ON t.scan_id = s.id
      WHERE t.id = $targetId AND s.tenant_id = $tenantId;
    `;
    return this.db.query(sql).get({ $targetId: targetId, $tenantId: tenantId }) as any;
  }

  async getPortsByTarget(targetId: number) {
    const sql = `
      SELECT port, service, version, protocol, transport
      FROM ports
      WHERE target_id = $targetId
      ORDER BY port ASC;
    `;
    return this.db.query(sql).all({ $targetId: targetId }) as any[];
  }

  async getHttpStackByTarget(targetId: number) {
    const sql = `
      SELECT name, version
      FROM http_stack
      WHERE target_id = $targetId
      ORDER BY name ASC;
    `;
    return this.db.query(sql).all({ $targetId: targetId }) as any[];
  }

  // 🟢 Aislado por TenantId: Evita que Pepe vea OSINT de infraestructura descubierto por María
  async getInfraByIp(ip: string, tenantId: number) {
    const sql = `
      SELECT 
        i.asn, i.asn_owner as asnOwner, i.org, i.country, i.asname, i.region,
        i.isCloud, i.isProxy, i.reverse, i.last_updated as lastUpdated
      FROM infrastructure i
      INNER JOIN scans s ON i.scan_id = s.id
      WHERE i.ip = $ip AND s.tenant_id = $tenantId
      ORDER BY i.last_updated DESC LIMIT 1;
    `;
    return this.db.query(sql).get({ $ip: ip, $tenantId: tenantId }) as any;
  }

  // 🟢 Aislado por TenantId: Protege los datos WHOIS para que pertenezcan solo al flujo legítimo
  async getWhoisByRootDomain(rootDomain: string, tenantId: number) {
    const sql = `
      SELECT w.registrar, w.creationDate, w.expirationDate, w.nameServers, w.emails
      FROM whois_data w
      INNER JOIN targets t ON w.root_domain = t.root_domain
      INNER JOIN scans s ON t.scan_id = s.id
      WHERE w.root_domain = $rootDomain AND s.tenant_id = $tenantId 
      LIMIT 1;
    `;
    return this.db.query(sql).get({ $rootDomain: rootDomain, $tenantId: tenantId }) as any;
  }

async getRecentChangesByHost(host: string, tenantId: number, limit: number = 5) {
    const sql = `
      SELECT 
        sc.change_type as changeType, 
        sc.field_changed as fieldChanged, 
        sc.old_value as oldValue, 
        sc.new_value as newValue, 
        sc.created_at as createdAt 
      FROM scan_changes sc
      INNER JOIN scans s ON sc.scan_id = s.id
      WHERE sc.host = $host AND s.tenant_id = $tenantId
      ORDER BY sc.created_at DESC 
      LIMIT $limit;
    `;
    
    return this.db.query(sql).all({ 
      $host: host, 
      $tenantId: tenantId, 
      $limit: limit 
    }) as Array<{
      changeType: number;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>;
  }

  // 🟢 Aislado por TenantId: Evita enumeración lateral de subdominios ajenos apuntando a la misma IP pública compartida
  async getRelatedHostsByIp(ip: string, currentTargetId: number, tenantId: number, limit: number = 10) {
    const sql = `
      SELECT t.host
      FROM targets t
      INNER JOIN scans s ON t.scan_id = s.id
      WHERE t.ip = $ip 
        AND t.id != $currentTargetId
        AND s.tenant_id = $tenantId
      GROUP BY t.host
      LIMIT $limit;
    `;
    return this.db.query(sql).all({ $ip: ip, $currentTargetId: currentTargetId, $tenantId: tenantId, $limit: limit }) as any[];
  }

  async createScan(params: { tenantId: number; organizationId: number; targetRoot: string }): Promise<number> {
    const sql = `
      INSERT INTO scans (tenant_id, organization_id, target_root, created_at, status)
      VALUES (?, ?, ?, CURRENT_TIMESTAMP, 'running')
    `;
    const result = this.db.prepare(sql).run(params.tenantId, params.organizationId, params.targetRoot);
    
    // Retornamos el id que Bun y SQLite acaban de generar
    return Number(result.lastInsertRowid);
  }
}
