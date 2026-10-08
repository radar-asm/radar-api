import { Database } from "bun:sqlite";
import type { ASNIntel, AnalyzedTarget, BypassAttempt } from "../types";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
type TargetBaseRow = {
  id: number;
  host: string;
  ip: string;
  title: string;
  whoisRaw: string | null;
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
  analysisPhase: number;
  analysisState: string;
  analysisConfidence: string;
  evidenceJson: string | null;
};

// 2. Tipo limpio que exige tu contrato de aplicación
export type TargetBaseInfo = {
  id: number;
  host: string;
  ip: string;
  title: string;
  whoisRaw: string | null;
  statusCode: number;
  webserver: string;
  appStatus: number;
  priority: number;
  cdn: number;
  rootDomain: string;
  hsts: boolean;
  csp: boolean;
  xfo: boolean;
  nosniff: boolean;
  analysisPhase: number;
  analysisState: string;
  analysisConfidence: string;
  evidenceJson: string | null;
};

export type FinalizationTarget = {
  id: number;
  scanId: number;
  host: string;
  ip: string;
  statusCode: number;
  title: string | null;
  webserver: string | null;
  cdn: number;
  infraType: number;
  priority: number;
  appStatus: number;
  hsts: number;
  csp: number;
  xfo: number;
  nosniff: number;
  analysisPhase: number;
  analysisState: string;
  analysisConfidence: string;
  evidenceJson: string | null;
  openPortsJson: string;
  httpStackJson: string;
  infraCloud: boolean;
  infraProxy: boolean;
};

export type ScanReportData = {
  scan: {
    id: number;
    tenantId: number;
    organizationId: number | null;
    tenantType: string;
    targetRoot: string;
    status: string;
    createdAt: string;
    internalOwnerAccess: number;
    totalHosts: number;
    reachableHosts: number;
    phase3Hosts: number;
    totalPorts: number;
  };
  targets: Array<{
    id: number;
    host: string;
    ip: string | null;
    url: string | null;
    statusCode: number | null;
    title: string | null;
    webserver: string | null;
    priority: number;
    cdn: number;
    scanStatus: string;
    analysisPhase: number;
    analysisState: string;
    analysisConfidence: string;
    evidenceJson: string | null;
    hsts: number;
    csp: number;
    xfo: number;
    nosniff: number;
    rootDomain: string | null;
    registrar: string | null;
    whoisCreatedAt: string | null;
    whoisExpiresAt: string | null;
    nameServers: string | null;
    asn: string | null;
    asnOwner: string | null;
    country: string | null;
    region: string | null;
    isCloud: number;
    isProxy: number;
    portsJson: string;
    stackJson: string;
    attemptsJson: string;
  }>;
  changes: Array<{
    host: string;
    changeType: 1 | 2 | 3 | null;
    fieldChanged: string | null;
    oldValue: string | null;
    newValue: string | null;
    createdAt: string;
  }>;
  totalChanges: number;
};

export class SQLiteScanRepository {
  constructor(private db: Database) {
    this.ensureAnalysisColumns();
  }

  private ensureAnalysisColumns(): void {
    const columns = [
      ["action", "INTEGER DEFAULT 0"],
      ["whois_raw", "TEXT"],
      ["ip_api_enriched", "INTEGER DEFAULT 0"],
      ["ip_api_enriched_at", "DATETIME"],
      ["analysis_phase", "INTEGER DEFAULT 0"],
      ["analysis_state", "TEXT DEFAULT 'partial'"],
      ["analysis_confidence", "TEXT DEFAULT 'low'"],
      ["evidence_json", "TEXT"],
    ] as const;
    const existing = this.db.prepare("PRAGMA table_info(targets);").all() as { name: string }[];
    const existingNames = new Set(existing.map((column: { name: string }): string => column.name));

    for (const [name, definition] of columns) {
      if (!existingNames.has(name)) {
        this.db.run(`ALTER TABLE targets ADD COLUMN ${name} ${definition};`);
      }
    }

    const infrastructureColumns = [
      ["ip_api_enriched", "INTEGER DEFAULT 0"],
      ["ip_api_enriched_at", "DATETIME"],
    ] as const;
    const infrastructure = this.db.prepare("PRAGMA table_info(infrastructure);").all() as {
      name: string;
    }[];
    const infrastructureNames = new Set(
      infrastructure.map((column: { name: string }): string => column.name),
    );
    for (const [name, definition] of infrastructureColumns) {
      if (infrastructure.length > 0 && !infrastructureNames.has(name)) {
        this.db.run(`ALTER TABLE infrastructure ADD COLUMN ${name} ${definition};`);
      }
    }
  }

  async saveUpdateByWebhook(
    scanId: number | bigint,
    target: AnalyzedTarget, // Aquí pasas el 'scoringTarget' ya normalizado (garantiza target.host)
    priority: number,
    appStatus: number,
    isServerTrustful: boolean,
  ): Promise<number | false> {
    const numericScanId = Number(scanId);
    const host = target.host;
    const trustfulValue = isServerTrustful ? 1 : 0;
    const analysisPhase = target.analysis_phase ?? 2;
    const analysisState = target.analysis_state ?? "partial";
    const analysisConfidence =
      analysisPhase >= 3 ? "medium" : (target.analysis_confidence ?? "low");
    const evidenceJson = target.evidence ? JSON.stringify(target.evidence) : null;
    const whoisRaw = target.whois_raw || target.whois?.raw || null;
    const hasWhois = Boolean(
      whoisRaw ||
      target.whois?.registrar ||
      target.whois?.creationDate ||
      target.whois?.expirationDate ||
      target.whois?.nameServers?.length ||
      target.whois?.emails,
    );
    const rootDomain = hasWhois ? normalizeOrgDomain(target.host) : null;

    // 1. Verificar existencia del target base
    let existing = this.db
      .prepare(
        "SELECT id, analysis_phase as analysisPhase FROM targets WHERE scan_id = ? AND host = ?",
      )
      .get(numericScanId, host) as { id: number; analysisPhase: number } | undefined;

    // Si no existe (raro si usás registerHost antes, pero fallback seguro), lo creamos plano
    if (!existing) {
      const insertQuery = `
      INSERT INTO targets (
        scan_id, host, ip, priority, scan_status,
        analysis_phase, analysis_state, analysis_confidence, evidence_json
      )
      VALUES (?, ?, ?, ?, 'PROCESSING', ?, ?, ?, ?)
    `;
      this.db
        .prepare(insertQuery)
        .run(
          numericScanId,
          host,
          target.ip || "0.0.0.0",
          priority,
          analysisPhase,
          analysisState,
          analysisConfidence,
          evidenceJson,
        );

      existing = this.db
        .prepare(
          "SELECT id, analysis_phase as analysisPhase FROM targets WHERE scan_id = ? AND host = ?",
        )
        .get(numericScanId, host) as { id: number; analysisPhase: number };
    }

    const targetId = existing.id;
    if (analysisPhase < (existing.analysisPhase ?? 0)) return false;

    // 2. EJECUTAR TRANSACCIÓN DE PERSISTENCIA MULTICAPA (Inmune a bloqueos con WAL)

    const transaction = this.db.transaction((): void => {
      // A. Actualizar datos base del Target (Fase 2 y 3 fusionadas)
      if (hasWhois && rootDomain) {
        const whois = target.whois;
        this.db
          .prepare(
            `
            INSERT INTO whois_data (
              root_domain, registrar, creationDate, expirationDate, nameServers, raw, emails
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(root_domain) DO UPDATE SET
              registrar = COALESCE(NULLIF(excluded.registrar, ''), whois_data.registrar),
              creationDate = COALESCE(NULLIF(excluded.creationDate, ''), whois_data.creationDate),
              expirationDate = COALESCE(NULLIF(excluded.expirationDate, ''), whois_data.expirationDate),
              nameServers = COALESCE(NULLIF(excluded.nameServers, '[]'), whois_data.nameServers),
              raw = COALESCE(NULLIF(excluded.raw, ''), whois_data.raw),
              emails = COALESCE(NULLIF(excluded.emails, ''), whois_data.emails)
          `,
          )
          .run(
            rootDomain,
            whois?.registrar || "",
            whois?.creationDate || "",
            whois?.expirationDate || "",
            JSON.stringify(whois?.nameServers || []),
            whoisRaw || "",
            typeof whois?.emails === "string" ? whois.emails : JSON.stringify(whois?.emails || []),
          );
      }

      const updateTargetQuery = `
        UPDATE targets 
        SET 
          ip = COALESCE(?, ip),
          url = COALESCE(?, url),
          root_domain = COALESCE(?, root_domain),
          status_code = ?,
          title = COALESCE(?, title),
          whois_raw = COALESCE(?, whois_raw),
          webserver = COALESCE(?, webserver),
          cdn = COALESCE(?, cdn),
          action = ?,
          priority = ?, 
          app_status = ?, 
          is_server_trustful = ?,
          hsts = ?, csp = ?, xfo = ?, nosniff = ?,
          analysis_phase = ?,
          analysis_state = ?,
          analysis_confidence = ?,
          evidence_json = COALESCE(?, evidence_json),
          scan_status = CASE WHEN ? >= 3 THEN 'DONE' ELSE 'PROCESSING' END
        WHERE id = ? AND ? >= COALESCE(analysis_phase, 0)
      `;
      const cdnValue = target.cdn ? 1 : 0;
      this.db
        .prepare(updateTargetQuery)
        .run(
          target.ip || "0.0.0.0",
          target.url || null,
          rootDomain || null,
          target.status_code ?? null,
          target.title || null,
          whoisRaw,
          target.webserver || null,
          cdnValue,
          target.action ?? 0,
          priority,
          appStatus,
          trustfulValue,
          target.http_intel?.security?.hsts ? 1 : 0,
          target.http_intel?.security?.csp ? 1 : 0,
          target.http_intel?.security?.xfo ? 1 : 0,
          target.http_intel?.security?.nosniff ? 1 : 0,
          analysisPhase,
          analysisState,
          analysisConfidence,
          evidenceJson,
          analysisPhase,
          targetId,
          analysisPhase,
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
    return targetId;
  }

  async saveHttpAttempts(
    scanId: number | bigint,
    host: string,
    attempts: BypassAttempt[],
  ): Promise<number> {
    const numericScanId = Number(scanId);
    const target = this.db
      .prepare("SELECT id FROM targets WHERE scan_id = ? AND host = ? LIMIT 1")
      .get(numericScanId, host) as { id: number } | undefined;
    if (!target || !Array.isArray(attempts) || attempts.length === 0) return 0;

    const insertAttempt = this.db.prepare(`
      INSERT INTO http_attempts (
        target_id, ordinal, kind, method, request_header, status_code,
        size_bytes, size_complete, error, attempted_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(target_id, ordinal) DO NOTHING
    `);

    const transaction = this.db.transaction((): number => {
      let inserted = 0;
      attempts.forEach((attempt, ordinal): void => {
        if (!attempt || !attempt.method || attempt.method === "none") return;

        const statusCode =
          Number.isInteger(attempt.status) && attempt.status >= 100 && attempt.status <= 599
            ? attempt.status
            : null;
        const sizeBytes =
          Number.isFinite(attempt.size) && attempt.size >= 0 ? Math.floor(attempt.size) : null;
        const result = insertAttempt.run(
          target.id,
          ordinal,
          attempt.header === null ? "baseline" : "header_probe",
          attempt.method,
          attempt.header,
          statusCode,
          sizeBytes,
          typeof attempt.size_complete === "boolean" ? Number(attempt.size_complete) : null,
          attempt.error || null,
          attempt.timestamp || new Date().toISOString(),
        );
        inserted += Number(result.changes);
      });
      return inserted;
    });

    return transaction();
  }

  async getScanReportData(
    scanId: number,
    tenantId: number,
    userId: number,
  ): Promise<ScanReportData | null> {
    const scan = this.db
      .prepare(
        `
        SELECT
          s.id,
          s.tenant_id as tenantId,
          s.organization_id as organizationId,
          tn.tenant_type as tenantType,
          s.target_root as targetRoot,
          s.status,
          s.created_at as createdAt,
          EXISTS (
            SELECT 1
            FROM tenant_organizations membership
            WHERE membership.tenant_id = s.tenant_id
              AND membership.organization_id = s.organization_id
              AND membership.user_id = ?
              AND membership.granted_role = 'internal_owner'
          ) as internalOwnerAccess,
          COUNT(DISTINCT t.id) as totalHosts,
          COUNT(DISTINCT CASE WHEN t.status_code BETWEEN 100 AND 599 THEN t.id END) as reachableHosts,
          COUNT(DISTINCT CASE WHEN t.analysis_phase >= 3 THEN t.id END) as phase3Hosts,
          COALESCE((
            SELECT COUNT(*)
            FROM ports p
            JOIN targets port_target ON port_target.id = p.target_id
            WHERE port_target.scan_id = s.id
          ), 0) as totalPorts
        FROM scans s
        JOIN tenants tn ON tn.id = s.tenant_id
        LEFT JOIN targets t ON t.scan_id = s.id
        WHERE s.id = ? AND s.tenant_id = ?
        GROUP BY s.id
      `,
      )
      .get(userId, scanId, tenantId) as ScanReportData["scan"] | undefined;

    if (!scan) return null;

    const targets = this.db
      .prepare(
        `
        SELECT
          t.id,
          t.host,
          t.ip,
          t.url,
          t.status_code as statusCode,
          t.title,
          t.webserver,
          COALESCE(t.priority, 0) as priority,
          COALESCE(t.cdn, 0) as cdn,
          t.scan_status as scanStatus,
          COALESCE(t.analysis_phase, 0) as analysisPhase,
          COALESCE(t.analysis_state, 'unknown') as analysisState,
          COALESCE(t.analysis_confidence, 'unknown') as analysisConfidence,
          t.evidence_json as evidenceJson,
          COALESCE(t.hsts, 0) as hsts,
          COALESCE(t.csp, 0) as csp,
          COALESCE(t.xfo, 0) as xfo,
          COALESCE(t.nosniff, 0) as nosniff,
          t.root_domain as rootDomain,
          w.registrar,
          w.creationDate as whoisCreatedAt,
          w.expirationDate as whoisExpiresAt,
          w.nameServers,
          i.asn,
          i.asn_owner as asnOwner,
          i.country,
          i.region,
          COALESCE(i.isCloud, 0) as isCloud,
          COALESCE(i.isProxy, 0) as isProxy,
          COALESCE((
            SELECT json_group_array(json_object(
              'port', p.port, 'service', p.service, 'version', p.version,
              'protocol', p.protocol, 'transport', p.transport
            )) FROM ports p WHERE p.target_id = t.id
          ), '[]') as portsJson,
          COALESCE((
            SELECT json_group_array(json_object('name', h.name, 'version', h.version))
            FROM http_stack h WHERE h.target_id = t.id
          ), '[]') as stackJson,
          COALESCE((
            SELECT json_group_array(json_object(
              'ordinal', a.ordinal, 'kind', a.kind, 'method', a.method,
              'requestHeader', a.request_header, 'statusCode', a.status_code,
              'sizeBytes', a.size_bytes, 'sizeComplete', a.size_complete,
              'error', a.error, 'attemptedAt', a.attempted_at
            )) FROM http_attempts a WHERE a.target_id = t.id
          ), '[]') as attemptsJson
        FROM targets t
        LEFT JOIN whois_data w ON w.root_domain = t.root_domain
        LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
        WHERE t.scan_id = ?
        ORDER BY t.priority DESC, t.host ASC
      `,
      )
      .all(scanId) as ScanReportData["targets"];

    const totalChanges = this.db
      .prepare("SELECT COUNT(*) as count FROM scan_changes WHERE scan_id = ?")
      .get(scanId) as { count: number };
    const changes = this.db
      .prepare(
        `
        SELECT host, change_type as changeType, field_changed as fieldChanged,
               old_value as oldValue, new_value as newValue, created_at as createdAt
        FROM scan_changes
        WHERE scan_id = ?
        ORDER BY id DESC
        LIMIT 100
      `,
      )
      .all(scanId) as ScanReportData["changes"];

    return { scan, targets, changes, totalChanges: totalChanges.count };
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

  // async findTargetsByScanId(
  //   scanId: number,
  //   tenantId: number,
  // ): Promise<
  //   {
  //     targetId: number;
  //     scanId: number;
  //     status: string;
  //     host: string;
  //     ip: string;
  //     priority: number;
  //     webserver: string;
  //     statusCode: number;
  //     cdn: number;
  //     hsts: number;
  //     csp: number;
  //     xfo: number;
  //     nosniff: number;
  //   }[]
  // > {
  //   const sql = `
  //     SELECT
  //       t.id as targetId,
  //       t.scan_id as scanId,
  //       t.scan_status as status,
  //       t.host, t.ip, t.priority, t.webserver,
  //       t.status_code as statusCode, t.cdn, t.hsts, t.csp, t.xfo, t.nosniff,
  //       COALESCE(t.analysis_phase, 0) as analysisPhase,
  //       COALESCE(t.analysis_state, 'partial') as analysisState,
  //       COALESCE(t.analysis_confidence, 'low') as analysisConfidence,
  //       t.evidence_json as evidenceJson
  //     FROM targets t
  //     INNER JOIN scans s ON t.scan_id = s.id
  //     WHERE t.scan_id = $scanId AND s.tenant_id = $tenantId
  //     ORDER BY t.priority DESC, t.host ASC;
  //   `;

  //   return this.db.query(sql).all({ $scanId: scanId, $tenantId: tenantId }) as Array<{
  //     targetId: number;
  //     scanId: number;
  //     status: string;
  //     host: string;
  //     ip: string;
  //     priority: number;
  //     webserver: string;
  //     statusCode: number;
  //     cdn: number;
  //     hsts: number;
  //     csp: number;
  //     xfo: number;
  //     nosniff: number;
  //     analysisPhase: number;
  //     analysisState: string;
  //     analysisConfidence: string;
  //     evidenceJson: string | null;
  //   }>;
  // }

  async findTargetsMetadataByScanId(
    scanId: number,
    tenantId: number,
  ): Promise<
    {
      id: number;
      scanId: number;
      target: string;
      ip: string;
      asn: string | null;
      status: string;
      statusCode: number;
      url: string | null;
      priority: number;
      webserver: string;
      hsts: boolean;
      csp: boolean;
      xfo: boolean;
      nosniff: boolean;
      analysisPhase: number;
      analysisState: string;
      analysisConfidence: string;
      evidenceJson: string | null;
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
      i.asn as asn,
      COALESCE(t.status_code, 0) as statusCode,
      t.url as url,
      t.scan_status as status,
      t.priority, 
      COALESCE(t.webserver, 'Desconocido') as webserver, 
      t.hsts, 
      t.csp, 
      t.xfo, 
      t.nosniff,
      COALESCE(t.analysis_phase, 0) as analysisPhase,
      COALESCE(t.analysis_state, 'partial') as analysisState,
      COALESCE(t.analysis_confidence, 'low') as analysisConfidence,
      t.evidence_json as evidenceJson,
      COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as open_ports_raw,
      COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as http_stack_raw
    FROM targets t
    LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
    INNER JOIN scans s ON t.scan_id = s.id
    WHERE t.scan_id = $scanId AND s.tenant_id = $tenantId
  `;

    return this.db.query(query).all({ $scanId: scanId, $tenantId: tenantId }) as Array<{
      id: number;
      scanId: number;
      target: string;
      ip: string;
      asn: string | null;
      statusCode: number;
      url: string | null;
      status: string;
      priority: number;
      webserver: string;
      hsts: boolean;
      csp: boolean;
      xfo: boolean;
      nosniff: boolean;
      analysisPhase: number;
      analysisState: string;
      analysisConfidence: string;
      evidenceJson: string | null;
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
        AND COALESCE(i.ip_api_enriched, 0) = 0
      GROUP BY t.ip
    `;
    const rows = this.db.prepare(query).all(scanId) as { ip: string }[];
    return rows.map((row): string => row.ip);
  }

  async getTargetsForFinalization(scanId: number): Promise<FinalizationTarget[]> {
    const sql = `
      SELECT
        t.id, t.scan_id as scanId, t.host, t.ip,
        COALESCE(t.status_code, 0) as statusCode,
        t.title, t.webserver, COALESCE(t.cdn, 0) as cdn,
        COALESCE(t.infra_type, 0) as infraType,
        COALESCE(t.priority, 0) as priority,
        COALESCE(t.app_status, 0) as appStatus,
        COALESCE(t.hsts, 0) as hsts, COALESCE(t.csp, 0) as csp,
        COALESCE(t.xfo, 0) as xfo, COALESCE(t.nosniff, 0) as nosniff,
        COALESCE(t.analysis_phase, 0) as analysisPhase,
        COALESCE(t.analysis_state, 'partial') as analysisState,
        COALESCE(t.analysis_confidence, 'low') as analysisConfidence,
        t.evidence_json as evidenceJson,
        COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as openPortsJson,
        COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as httpStackJson,
        COALESCE(i.isCloud, 0) as infraCloud,
        COALESCE(i.isProxy, 0) as infraProxy
      FROM targets t
      LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE t.scan_id = ?
    `;
    return this.db.prepare(sql).all(scanId) as FinalizationTarget[];
  }

  async finalizeScan(
    scanId: number,
    updates: Array<{
      id: number;
      infraType: number;
      priority: number;
      analysisPhase: number;
      analysisState: string;
    }>,
  ): Promise<void> {
    const transaction = this.db.transaction((): void => {
      const updateTarget = this.db.prepare(`
        UPDATE targets
        SET infra_type = ?, priority = ?, analysis_phase = ?, analysis_state = ?,
            scan_status = 'DONE'
        WHERE id = ? AND scan_id = ?
      `);
      for (const update of updates) {
        updateTarget.run(
          update.infraType,
          update.priority,
          update.analysisPhase,
          update.analysisState,
          update.id,
          scanId,
        );
      }
      this.db.prepare("UPDATE scans SET status = 'completed' WHERE id = ?").run(scanId);
    });
    transaction();
  }

  async propagateIpIntelligence(scanId: number, ip: string, data: ASNIntel): Promise<void> {
    const exists = this.db
      .prepare("SELECT 1 FROM infrastructure WHERE scan_id = ? AND ip = ?")
      .get(scanId, ip);

    const asn = data.as?.match(/^AS\d+/i)?.[0] || data.as || null;
    const asn_owner = data.as || data.asname || null;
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
        SET asn = ?, asn_owner = ?, org = ?, country = ?, asname = ?, region = ?, hosting = ?, isCloud = ?, isProxy = ?, reverse = ?, ip_api_enriched = 1, ip_api_enriched_at = CURRENT_TIMESTAMP, last_updated = CURRENT_TIMESTAMP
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
          scan_id, ip, asn, asn_owner, org, country, asname, region, hosting, isCloud, isProxy, reverse, ip_api_enriched, ip_api_enriched_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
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

  // async saveChangeLog(
  //   scanId: number,
  //   host: string,
  //   changeType: "ADDED" | "REMOVED" | "MUTATION",
  //   field: string | null,
  //   oldVal: string | null,
  //   newVal: string | null,
  // ): Promise<void> {
  //   const typeMap = { ADDED: 1, REMOVED: 2, MUTATION: 3 };
  //   const numericType = typeMap[changeType] || 1;

  //   const sql = `
  //     INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value)
  //     VALUES (?, ?, ?, ?, ?, ?)
  //   `;
  //   this.db.prepare(sql).run(scanId, host, numericType, field, oldVal, newVal);
  // }

  // async getChangesByScanId(
  //   scanId: number,
  //   tenantId: number,
  // ): Promise<
  //   {
  //     host: string;
  //     changeType: 1|2|3;
  //     field: string | null;
  //     oldValue: string | null;
  //     newValue: string | null;
  //     createdAt: string;
  //   }[]
  // > {
  //   const query = `
  //       SELECT sc.host, sc.change_type as changeType, sc.field_changed as field, sc.old_value as oldValue, sc.new_value as newValue, sc.created_at as createdAt
  //       FROM scan_changes sc
  //       INNER JOIN scans s ON sc.scan_id = s.id
  //       WHERE sc.scan_id = ? AND s.tenant_id = ?
  //       ORDER BY sc.id ASC
  //   `;
  //   return this.db.prepare(query).all(scanId, tenantId) as Array<{
  //     host: string;
  //     changeType: 1|2|3;
  //     field: string | null;
  //     oldValue: string | null;
  //     newValue: string | null;
  //     createdAt: string;
  //   }>;
  // }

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
      t.whois_raw as whoisRaw,
      COALESCE(t.status_code, 0) as statusCode,
      COALESCE(t.webserver, 'Desconocido') as webserver,
      COALESCE(t.app_status, 0) as appStatus,
      COALESCE(t.priority, 0) as priority,
      COALESCE(t.cdn, 0) as cdn,
      COALESCE(t.root_domain, '') as rootDomain,
      COALESCE(t.hsts, 0) as hsts,
      COALESCE(t.csp, 0) as csp,
      COALESCE(t.xfo, 0) as xfo,
      COALESCE(t.nosniff, 0) as nosniff,
      COALESCE(t.analysis_phase, 0) as analysisPhase,
      COALESCE(t.analysis_state, 'partial') as analysisState,
      COALESCE(t.analysis_confidence, 'low') as analysisConfidence,
      t.evidence_json as evidenceJson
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
      cdn: Number(row.cdn),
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
    hosting: boolean;
    isCloud: boolean;
    isProxy: boolean;
    reverse: string;
    lastUpdated: string;
  } | null> {
    const sql = `
      SELECT 
        i.asn, i.asn_owner as asnOwner, i.org, i.country, i.asname, i.region,
        i.hosting, i.isCloud, i.isProxy, i.reverse, i.last_updated as lastUpdated
      FROM infrastructure i
      INNER JOIN scans s ON i.scan_id = s.id
      WHERE i.ip = $ip AND s.tenant_id = $tenantId
      ORDER BY i.last_updated DESC LIMIT 1;
    `;
    const row = this.db.query(sql).get({ $ip: ip, $tenantId: tenantId }) as {
      asn: string;
      asnOwner: string;
      org: string;
      country: string;
      asname: string;
      region: string;
      hosting: boolean;
      isCloud: boolean;
      isProxy: boolean;
      reverse: string;
      lastUpdated: string;
    } | null;
    if (!row) return null;
    return {
      ...row,
      hosting: Boolean(row.hosting),
      isCloud: Boolean(row.isCloud),
      isProxy: Boolean(row.isProxy),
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
    raw: string;
  } | null> {
    const sql = `
      SELECT w.registrar, w.creationDate, w.expirationDate, w.nameServers, w.emails, w.raw
      FROM whois_data w
      INNER JOIN targets t ON w.root_domain = t.root_domain
      INNER JOIN scans s ON t.scan_id = s.id
      WHERE w.root_domain = $rootDomain AND s.tenant_id = $tenantId 
      LIMIT 1;
    `;
    const row = this.db.query(sql).get({ $rootDomain: rootDomain, $tenantId: tenantId }) as {
      registrar: string;
      creationDate: string;
      expirationDate: string;
      nameServers: string | null;
      emails: string | null;
      raw: string | null;
    } | null;
    if (!row) return null;

    const parseList = (value: string | null): string[] => {
      if (!value) return [];
      try {
        const parsed = JSON.parse(value);
        return Array.isArray(parsed) ? parsed.map(String) : [value];
      } catch {
        return [value];
      }
    };

    return {
      registrar: row.registrar || "",
      creationDate: row.creationDate || "",
      expirationDate: row.expirationDate || "",
      nameServers: parseList(row.nameServers),
      emails: parseList(row.emails),
      raw: row.raw || "",
    };
  }

  async getRecentChangesByHost(
    host: string,
    tenantId: number,
    limit: number = 5,
  ): Promise<
    Array<{
      changeType: 1 | 2 | 3;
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
      changeType: 1 | 2 | 3;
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
    } catch {
      // Si la columna user_id no existe, devolvemos null y seguimos operando por tenant
      return null;
    }
  }

  async belongsToTenantAndOrganization(
    scanId: number,
    tenantId: number,
    organizationId: number,
  ): Promise<boolean> {
    const row = this.db
      .prepare(
        "SELECT 1 as valid FROM scans WHERE id = ? AND tenant_id = ? AND organization_id = ? LIMIT 1",
      )
      .get(scanId, tenantId, organizationId) as { valid: number } | undefined;
    return row?.valid === 1;
  }
}
