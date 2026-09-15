import { Database } from "bun:sqlite";
import type { ASNIntel, AnalyzedTarget } from "../types";
type TargetBaseRow = {
  id: number;
  host: string;
  ip: string;
  title: string;
  statusCode: number;
  webserver: string;
  appStatus: number;
  priority: number;
  cdn: number;
  rootDomain: string | null;
  hsts: number;
  csp: number;
  xfo: number;
  nosniff: number;
};

// 2. Tipo limpio que exige tu contrato de aplicación
export type TargetBaseInfo = {
  id: number;
  host: string;
  ip: string;
  title: string;
  statusCode: number;
  webserver: string;
  appStatus: number;
  priority: number;
  cdn: boolean;
  rootDomain: string;
  hsts: boolean;
  csp: boolean;
  xfo: boolean;
  nosniff: boolean;
};
export class SQLiteScanRepository {
  constructor(private db: Database) {}

  async saveUpdateByWebhook(
    scanId: number | bigint,
    target: AnalyzedTarget, // Aquí pasas el 'scoringTarget' ya normalizado (garantiza target.host)
    priority: number,
    appStatus: number,
    isServerTrustful: boolean,
  ): Promise<void> {
    const numericScanId = Number(scanId);
    const host = target.host;
    const trustfulValue = isServerTrustful ? 1 : 0;

    // 1. Verificar existencia del target base
    let existing = this.db
      .prepare("SELECT id FROM targets WHERE scan_id = ? AND host = ?")
      .get(numericScanId, host) as { id: number } | undefined;

    // Si no existe (raro si usás registerHost antes, pero fallback seguro), lo creamos plano
    if (!existing) {
      const insertQuery = `
      INSERT INTO targets (scan_id, host, ip, priority, scan_status) 
      VALUES (?, ?, ?, ?, 'DISCOVERED')
    `;
      this.db.prepare(insertQuery).run(numericScanId, host, target.ip || "0.0.0.0", priority);

      existing = this.db
        .prepare("SELECT id FROM targets WHERE scan_id = ? AND host = ?")
        .get(numericScanId, host) as { id: number };
    }

    const targetId = existing.id;

    // 2. EJECUTAR TRANSACCIÓN DE PERSISTENCIA MULTICAPA (Inmune a bloqueos con WAL)

    const transaction = this.db.transaction((): void => {
      // A. Actualizar datos base del Target (Fase 2 y 3 fusionadas)
      const updateTargetQuery = `
        UPDATE targets 
        SET 
          ip = COALESCE(?, ip),
          url = COALESCE(?, url),
          status_code = ?,
          title = COALESCE(?, title),
          webserver = COALESCE(?, webserver),
          cdn = COALESCE(?, cdn),
          priority = ?, 
          app_status = ?, 
          is_server_trustful = ?,
          hsts = ?, csp = ?, xfo = ?, nosniff = ?,
          scan_status = 'COMPLETED'
        WHERE id = ?
      `;

      this.db
        .prepare(updateTargetQuery)
        .run(
          target.ip || "0.0.0.0",
          target.url || null,
          target.status_code ?? null,
          target.title || null,
          target.webserver || null,
          target.cdn ?? 0,
          priority,
          appStatus,
          trustfulValue,
          target.http_intel?.security?.hsts ? 1 : 0,
          target.http_intel?.security?.csp ? 1 : 0,
          target.http_intel?.security?.xfo ? 1 : 0,
          target.http_intel?.security?.nosniff ? 1 : 0,
          targetId,
        );

      // B. Actualizar Capa de Infraestructura (ASN, País) si vienen en el payload (Fase 2)
      if (target.asn || target.country) {
        const infraSql = `
          INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, last_updated) 
          VALUES ($scan_id, $ip, $asn, $asn_owner, $country, CURRENT_TIMESTAMP)
          ON CONFLICT(scan_id, ip) DO UPDATE SET  
            asn = COALESCE(excluded.asn, infrastructure.asn),
            asn_owner = COALESCE(excluded.asn_owner, infrastructure.asn_owner),
            country = COALESCE(excluded.country, infrastructure.country),
            last_updated = CURRENT_TIMESTAMP
        `;
        this.db.prepare(infraSql).run({
          $scan_id: numericScanId,
          $ip: target.ip || "0.0.0.0",
          $asn: target.asn || null,
          $asn_owner: target.asn_owner || null,
          $country: target.country || null,
        });
      }

      // C. Sincronizar Puertos (Fase 3) - Solo si el array contiene datos mapeados
      if (Array.isArray(target.open_ports) && target.open_ports.length > 0) {
        this.db.prepare("DELETE FROM ports WHERE target_id = ?").run(targetId);
        const portStmt = this.db.prepare(`
          INSERT INTO ports (target_id, port, protocol, transport, service, version)
          VALUES (?, ?, ?, ?, ?, ?)
        `);
        for (const p of target.open_ports) {
          portStmt.run(
            targetId,
            p.port,
            p.protocol || 1, // Tu ID interno de protocolo
            p.transport || 20,
            p.service || "unknown",
            p.version || null,
          );
        }
      }

      // D. Sincronizar Stack de Tecnologías (Fase 3)
      if (Array.isArray(target.http_stack) && target.http_stack.length > 0) {
        this.db.prepare("DELETE FROM http_stack WHERE target_id = ?").run(targetId);
        const stackStmt = this.db.prepare(
          "INSERT INTO http_stack (target_id, name, version) VALUES (?, ?, ?)",
        );
        for (const tech of target.http_stack) {
          stackStmt.run(targetId, tech.name, tech.version || null);
        }
      }
    });

    // Ejecuta de forma atómica todo el bloque en un único flush de disco
    transaction();
  }

  async findLastScanByTarget(
    target: string | null | undefined,
    tenantId: number,
  ): Promise<{ scanId: number; targetRoot: string; createdAt: string } | null> {
    const query = `
    SELECT id as scanId, target_root as targetRoot, created_at as createdAt
    FROM scans 
    WHERE tenant_id = $tenantId
      AND ($target IS NULL OR target_root = $target)
    ORDER BY created_at DESC 
    LIMIT 1
  `;

    // Mapeamos los parámetros. Si target viene vacío (o "null" string si lo manejás como fallback),
    // le pasamos null al motor de la base de datos para que saltee la validación.
    const params = {
      $target: target || null,
      $tenantId: tenantId,
    };

    return this.db.query(query).get(params) as {
      scanId: number;
      targetRoot: string;
      createdAt: string;
    } | null;
  }

  async findTargetsByScanId(
    scanId: number,
    tenantId: number,
  ): Promise<
    {
      targetId: number;
      scanId: number;
      status: string;
      host: string;
      ip: string;
      priority: number;
      webserver: string;
      statusCode: number;
      cdn: number;
      hsts: number;
      csp: number;
      xfo: number;
      nosniff: number;
    }[]
  > {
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

    return this.db.query(sql).all({ $scanId: scanId, $tenantId: tenantId }) as Array<{
      targetId: number;
      scanId: number;
      status: string;
      host: string;
      ip: string;
      priority: number;
      webserver: string;
      statusCode: number;
      cdn: number;
      hsts: number;
      csp: number;
      xfo: number;
      nosniff: number;
    }>;
  }

  async findTargetsMetadataByScanId(
    scanId: number,
    tenantId: number,
  ): Promise<
    {
      id: number;
      scanId: number;
      target: string;
      ip: string;
      status: string;
      statusCode: number;
      url: string | null;
      priority: number;
      webserver: string;
      hsts: boolean;
      csp: boolean;
      xfo: boolean;
      nosniff: boolean;
      open_ports_raw: string;
      http_stack_raw: string;
    }[]
  > {
    const query = `
    SELECT 
      t.id as id,
      t.scan_id as scanId, 
      t.host as target, 
      t.ip, 
      COALESCE(t.status_code, 0) as statusCode,
      t.url as url,
      t.scan_status as status,
      t.priority, 
      COALESCE(t.webserver, 'Desconocido') as webserver, 
      t.hsts, 
      t.csp, 
      t.xfo, 
      t.nosniff,
      COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as open_ports_raw,
      COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as http_stack_raw
    FROM targets t
    INNER JOIN scans s ON t.scan_id = s.id
    WHERE t.scan_id = $scanId AND s.tenant_id = $tenantId
  `;

    return this.db.query(query).all({ $scanId: scanId, $tenantId: tenantId }) as Array<{
      id: number;
      scanId: number;
      target: string;
      ip: string;
      statusCode: number;
      url: string | null;
      status: string;
      priority: number;
      webserver: string;
      hsts: boolean;
      csp: boolean;
      xfo: boolean;
      nosniff: boolean;
      open_ports_raw: string;
      http_stack_raw: string;
    }>;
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
    return rows.map((row): string => row.ip);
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
    const isCloud = data.hosting === true || data.isCloud === true ? 1 : 0;
    const isProxy = data.proxy === true ? 1 : 0;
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
    const typeMap = { ADDED: 1, REMOVED: 2, MUTATION: 3 };
    const numericType = typeMap[changeType] || 1;

    const sql = `
      INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value)
      VALUES (?, ?, ?, ?, ?, ?)
    `;
    this.db.prepare(sql).run(scanId, host, numericType, field, oldVal, newVal);
  }

  async getChangesByScanId(
    scanId: number,
    tenantId: number,
  ): Promise<
    {
      host: string;
      changeType: number;
      field: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }[]
  > {
    const query = `
        SELECT sc.host, sc.change_type as changeType, sc.field_changed as field, sc.old_value as oldValue, sc.new_value as newValue, sc.created_at as createdAt
        FROM scan_changes sc
        INNER JOIN scans s ON sc.scan_id = s.id
        WHERE sc.scan_id = ? AND s.tenant_id = ?
        ORDER BY sc.id ASC
    `;
    return this.db.prepare(query).all(scanId, tenantId) as Array<{
      host: string;
      changeType: number;
      field: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>;
  }

  async getRecentScansHistory(
    tenantId: number,
    targetRoot: string,
    limit: number = 5,
  ): Promise<{ id: number; createdAt: string; added: number; removed: number; mutated: number }[]> {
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
        AND s.target_root = $targetRoot
      GROUP BY s.id, s.created_at
      ORDER BY s.created_at DESC
      LIMIT $limit;
    `;

    return this.db
      .query(query)
      .all({ $tenantId: tenantId, $targetRoot: targetRoot, $limit: limit }) as {
      id: number;
      createdAt: string;
      added: number;
      removed: number;
      mutated: number;
    }[];
  }

  async getTargetBaseInfo(targetId: number, tenantId: number): Promise<TargetBaseInfo | null> {
    const sql = `
    SELECT 
      t.id,
      t.host,
      t.ip,
      COALESCE(t.title, '') as title,
      COALESCE(t.status_code, 0) as statusCode,
      COALESCE(t.webserver, 'Desconocido') as webserver,
      COALESCE(t.app_status, 0) as appStatus,
      COALESCE(t.priority, 0) as priority,
      COALESCE(t.cdn, 0) as cdn,
      COALESCE(t.root_domain, '') as rootDomain,
      COALESCE(t.hsts, 0) as hsts,
      COALESCE(t.csp, 0) as csp,
      COALESCE(t.xfo, 0) as xfo,
      COALESCE(t.nosniff, 0) as nosniff
    FROM targets t
    INNER JOIN scans s ON t.scan_id = s.id
    WHERE t.id = $targetId AND s.tenant_id = $tenantId
    LIMIT 1;
  `;

    // Se pasa el tipo genérico a .get<TargetBaseRow>()
    const row = this.db
      .query(sql)
      .get({ $targetId: targetId, $tenantId: tenantId }) as TargetBaseRow | null;

    if (!row) return null;

    // Normalización estricta de tipos (0/1 -> boolean)
    return {
      ...row,
      rootDomain: row.rootDomain || row.host.split(".").slice(-2).join("."),
      cdn: Boolean(row.cdn),
      hsts: Boolean(row.hsts),
      csp: Boolean(row.csp),
      xfo: Boolean(row.xfo),
      nosniff: Boolean(row.nosniff),
    };
  }
  async getPortsByTarget(targetId: number): Promise<
    Array<{
      port: number;
      service: string;
      version: string | null;
      protocol: number;
      transport: number;
    }>
  > {
    const sql = `
      SELECT port, service, version, protocol, transport
      FROM ports
      WHERE target_id = $targetId
      ORDER BY port ASC;
    `;
    return this.db.query(sql).all({ $targetId: targetId }) as {
      port: number;
      service: string;
      version: string | null;
      protocol: number;
      transport: number;
    }[];
  }

  async getHttpStackByTarget(targetId: number): Promise<
    Array<{
      port: number;
      service: string;
      version: string | null;
      protocol: number;
      transport: number;
    }>
  > {
    const sql = `
      SELECT name, version
      FROM http_stack
      WHERE target_id = $targetId
      ORDER BY name ASC;
    `;
    return this.db.query(sql).all({ $targetId: targetId }) as {
      port: number;
      service: string;
      version: string | null;
      protocol: number;
      transport: number;
    }[];
  }

  // 🟢 Aislado por TenantId: Evita que Pepe vea OSINT de infraestructura descubierto por María
  async getInfraByIp(
    ip: string,
    tenantId: number,
  ): Promise<{
    asn: string;
    asnOwner: string;
    org: string;
    country: string;
    asname: string;
    region: string;
    isCloud: boolean;
    isProxy: boolean;
    reverse: string;
    lastUpdated: string;
  }> {
    const sql = `
      SELECT 
        i.asn, i.asn_owner as asnOwner, i.org, i.country, i.asname, i.region,
        i.isCloud, i.isProxy, i.reverse, i.last_updated as lastUpdated
      FROM infrastructure i
      INNER JOIN scans s ON i.scan_id = s.id
      WHERE i.ip = $ip AND s.tenant_id = $tenantId
      ORDER BY i.last_updated DESC LIMIT 1;
    `;
    return this.db.query(sql).get({ $ip: ip, $tenantId: tenantId }) as {
      asn: string;
      asnOwner: string;
      org: string;
      country: string;
      asname: string;
      region: string;
      isCloud: boolean;
      isProxy: boolean;
      reverse: string;
      lastUpdated: string;
    };
  }

  // 🟢 Aislado por TenantId: Protege los datos WHOIS para que pertenezcan solo al flujo legítimo
  async getWhoisByRootDomain(
    rootDomain: string,
    tenantId: number,
  ): Promise<{
    registrar: string;
    creationDate: string;
    expirationDate: string;
    nameServers: string[];
    emails: string[];
  }> {
    const sql = `
      SELECT w.registrar, w.creationDate, w.expirationDate, w.nameServers, w.emails
      FROM whois_data w
      INNER JOIN targets t ON w.root_domain = t.root_domain
      INNER JOIN scans s ON t.scan_id = s.id
      WHERE w.root_domain = $rootDomain AND s.tenant_id = $tenantId 
      LIMIT 1;
    `;
    return this.db.query(sql).get({ $rootDomain: rootDomain, $tenantId: tenantId }) as {
      registrar: string;
      creationDate: string;
      expirationDate: string;
      nameServers: string[];
      emails: string[];
    };
  }

  async getRecentChangesByHost(
    host: string,
    tenantId: number,
    limit: number = 5,
  ): Promise<
    Array<{
      changeType: number;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>
  > {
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
      $limit: limit,
    }) as Array<{
      changeType: number;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>;
  }

  // 🟢 Aislado por TenantId: Evita enumeración lateral de subdominios ajenos apuntando a la misma IP pública compartida
  async getRelatedHostsByIp(
    ip: string,
    currentTargetId: number,
    tenantId: number,
    limit: number = 10,
  ): Promise<Array<{ host: string }>> {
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
    return this.db.query(sql).all({
      $ip: ip,
      $currentTargetId: currentTargetId,
      $tenantId: tenantId,
      $limit: limit,
    }) as {
      host: string;
    }[];
  }

  async createScan(tenantId: number, organizationId: number, targetRoot: string): Promise<number> {
    const sql = `
      INSERT INTO scans (tenant_id, organization_id, target_root, created_at, status)
      VALUES (?, ?, ?, CURRENT_TIMESTAMP, 'running')
    `;
    const result = this.db.prepare(sql).run(tenantId, organizationId, targetRoot);

    // Retornamos el id que Bun y SQLite acaban de generar
    return Number(result.lastInsertRowid);
  }

  async createScanWithOptionalUser(
    tenantId: number,
    organizationId: number,
    targetRoot: string,
    userId?: number,
  ): Promise<number> {
    // Intentamos primero insertar con user_id si se proporcionó
    if (typeof userId === "number") {
      try {
        const sqlWithUser = `
          INSERT INTO scans (tenant_id, organization_id, user_id, target_root, created_at, status)
          VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, 'running')
        `;
        const result = this.db
          .prepare(sqlWithUser)
          .run(tenantId, organizationId, userId, targetRoot);
        return Number(result.lastInsertRowid);
      } catch (err) {
        // Si la columna user_id no existe (es una base de datos vieja), caemos al insert sin user
        console.warn(
          "createScanWithOptionalUser: no se pudo insertar user_id, fallback sin user_id",
          err,
        );
      }
    }

    // Fallback: insertar sin user_id
    return this.createScan(tenantId, organizationId, targetRoot);
  }

  async getScanOwnerUserId(scanId: number): Promise<number | null> {
    try {
      const row = this.db.prepare("SELECT user_id FROM scans WHERE id = ?").get(scanId) as
        | { user_id?: number }
        | undefined;
      if (!row || typeof row.user_id !== "number") return null;
      return Number(row.user_id);
    } catch (err) {
      // Si la columna user_id no existe, devolvemos null y seguimos operando por tenant
      return null;
    }
  }
}
