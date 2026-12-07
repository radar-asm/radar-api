import type { VulnerabilityRecord } from "../../helpers/cveService";
import { normalizeDate } from "../../helpers/normalizeDate";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import type { PostgresDatabase, QueryRow } from "../../infra/postgres";
import type { CDN_PROVIDERS } from "../const";
import type {
  ASNIntel,
  AnalysisConfidence,
  AnalysisPhase,
  AnalysisState,
  AnalyzedTarget,
  BypassAttempt,
  ChangeType,
  HostDetailInfans,
  INFRA_TYPE,
  OpenPort,
  RadarWebhookRequest,
  WhoisIntel,
} from "../types";
import { EMPTY_SCAN_HOST_FILTERS, type ScanHostFilters } from "./domain/scanFilters";

function buildScanTargetPredicate(
  scanId: number,
  tenantId: number,
  filters: ScanHostFilters,
  ip?: string,
): { where: string; parameters: unknown[] } {
  const conditions = ["t.scan_id = $1", "s.tenant_id = $2"];
  const parameters: unknown[] = [scanId, tenantId];
  const addParameter = (value: unknown): string => {
    parameters.push(value);
    return `$${parameters.length}`;
  };

  if (filters.include.asn.length > 0) {
    conditions.push(
      `LOWER(COALESCE(i.asn, '')) = ANY(${addParameter(filters.include.asn.map((asn): string => asn.toLowerCase()))}::text[])`,
    );
  }
  if (filters.exclude.asn.length > 0) {
    conditions.push(
      `LOWER(COALESCE(i.asn, '')) <> ALL(${addParameter(filters.exclude.asn.map((asn): string => asn.toLowerCase()))}::text[])`,
    );
  }
  if (filters.include.httpStatus.length > 0) {
    conditions.push(
      `COALESCE(t.status_code, 0) = ANY(${addParameter(filters.include.httpStatus)}::int[])`,
    );
  }
  if (filters.exclude.httpStatus.length > 0) {
    conditions.push(
      `COALESCE(t.status_code, 0) <> ALL(${addParameter(filters.exclude.httpStatus)}::int[])`,
    );
  }
  if (filters.include.ports.length > 0) {
    conditions.push(
      `EXISTS (SELECT 1 FROM ports fp WHERE fp.target_id = t.id AND fp.port = ANY(${addParameter(filters.include.ports)}::int[]))`,
    );
  }
  if (filters.exclude.ports.length > 0) {
    conditions.push(
      `NOT EXISTS (SELECT 1 FROM ports fp WHERE fp.target_id = t.id AND fp.port = ANY(${addParameter(filters.exclude.ports)}::int[]))`,
    );
  }
  if (filters.include.webTechStack.length > 0) {
    const techValues = addParameter(filters.include.webTechStack);
    conditions.push(`(
      LOWER(BTRIM(COALESCE(t.webserver, ''))) = ANY(${techValues}::text[])
      OR EXISTS (
        SELECT 1 FROM http_stack fh
        WHERE fh.target_id = t.id
          AND LOWER(BTRIM(CONCAT_WS(' ', fh.name, fh.version))) = ANY(${techValues}::text[])
      )
    )`);
  }
  if (filters.exclude.webTechStack.length > 0) {
    const techValues = addParameter(filters.exclude.webTechStack);
    conditions.push(`(
      LOWER(BTRIM(COALESCE(t.webserver, ''))) <> ALL(${techValues}::text[])
      AND NOT EXISTS (
        SELECT 1 FROM http_stack fh
        WHERE fh.target_id = t.id
          AND LOWER(BTRIM(CONCAT_WS(' ', fh.name, fh.version))) = ANY(${techValues}::text[])
      )
    )`);
  }
  if (ip !== undefined) conditions.push(`t.ip = ${addParameter(ip)}`);

  return { where: conditions.join(" AND "), parameters };
}

export interface CachedCveEntry {
  vulnerabilities: string;
  updated_at: Date;
}

function parseCachedCveEntry(row: QueryRow): CachedCveEntry {
  const updatedAt = normalizeDate(row.updated_at);
  if (typeof row.vulnerabilities !== "string" || !updatedAt) {
    throw new Error("[REPOSITORY ERROR] Fila inválida en banner_cve_cache");
  }

  return {
    vulnerabilities: row.vulnerabilities,
    updated_at: updatedAt,
  };
}

function parseWebserverRow(row: QueryRow): string {
  if (typeof row.webserver !== "string") {
    throw new Error(
      "[REPOSITORY ERROR] Fila inválida en getUniqueWebservers: webserver no es string",
    );
  }

  return row.webserver;
}
type TargetBaseRow = {
  id: number;
  scanTenantId: number;
  host: string;
  ip: string;
  title: string;
  whoisRaw: string | null;
  statusCode: number;
  webserver: string;
  appStatus: 0 | 1;
  priority: number;
  cdn: CDN_PROVIDERS;
  rootDomain: string | null;
  hsts: number | null;
  csp: number | null;
  xfo: number | null;
  nosniff: number | null;
  analysisPhase: AnalysisPhase;
  analysisState: AnalysisState;
  analysisConfidence: AnalysisConfidence;
  evidenceJson: string | null;
};

export type TargetBaseInfo = Omit<
  TargetBaseRow,
  "rootDomain" | "hsts" | "csp" | "xfo" | "nosniff"
> & {
  rootDomain: string;
  hsts: boolean | null;
  csp: boolean | null;
  xfo: boolean | null;
  nosniff: boolean | null;
};

export type FinalizationTarget = {
  id: number;
  scanId: number;
  host: string;
  ip: string;
  statusCode: number;
  title: string | null;
  webserver: string | null;
  cdn: CDN_PROVIDERS;
  infraType: INFRA_TYPE;
  priority: number;
  appStatus: 0 | 1;
  hsts: number | null;
  csp: number | null;
  xfo: number | null;
  nosniff: number | null;
  analysisPhase: AnalysisPhase;
  analysisState: AnalysisState;
  analysisConfidence: AnalysisConfidence;
  evidenceJson: string | null;
  openPortsJson: string;
  httpStackJson: string;
  vulnerabilities?: VulnerabilityRecord[];
  infraCloud: boolean | null;
  infraProxy: boolean | null;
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
    cdn: CDN_PROVIDERS;
    scanStatus: string;
    analysisPhase: AnalysisPhase;
    analysisState: AnalysisState;
    analysisConfidence: string;
    evidenceJson: string | null;
    hsts: number | null;
    csp: number | null;
    xfo: number | null;
    nosniff: number | null;
    rootDomain: string | null;
    registrar: string | null;
    whoisCreatedAt: string | null;
    whoisExpiresAt: string | null;
    nameServers: string | null;
    asn: string | null;
    asnOwner: string | null;
    country: string | null;
    region: string | null;
    isCloud: 0 | 1 | null;
    isProxy: 0 | 1 | null;
    portsJson: string;
    stackJson: string;
    attemptsJson: string;
    vulnerabilitiesJson: string;
  }>;
  changes: Array<{
    host: string;
    changeType: ChangeType | null;
    fieldChanged: string | null;
    oldValue: string | null;
    newValue: string | null;
    createdAt: string;
  }>;
  totalChanges: number;
};

export type ScanFinalizationJob = {
  scanId: number;
  tenantId: number;
  userId: number | null;
  attempts: number;
  status: "running" | "completed";
  payload: Record<string, unknown> | null;
};

export type StaleRunningScan = {
  scanId: number;
  tenantId: number;
  userId: number | null;
};

export class PostgresScanRepository {
  constructor(private db: PostgresDatabase) {}

  async saveUpdateByWebhook(
    scanId: number | bigint,
    target: AnalyzedTarget,
    priority: number,
    appStatus: 0 | 1,
    isServerTrustful: boolean,
  ): Promise<number | false> {
    const numericScanId = Number(scanId);
    const host = target.host;
    const analysisPhase = target.analysis_phase ?? 2;
    const analysisState = target.analysis_state ?? "partial";
    const analysisConfidence =
      target.analysis_confidence ?? (analysisPhase >= 3 ? "medium" : "low");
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
    const rootDomain = hasWhois ? normalizeOrgDomain(host) : null;

    return this.db.withQueryTiming("webhook.saveTarget", () =>
      this.db.transaction(async (): Promise<number | false> => {
        // Serializa los webhooks del mismo host incluso cuando el target todavía no existe.
        // El lock es transaccional y se libera automáticamente al confirmar o revertir.
        await this.db
          .prepare("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
          .get(`${numericScanId}:${host}`);

        // Infrastructure is shared by every host that resolves to the same IP.
        // Serialize writers by its actual conflict key, not only by hostname.
        const infrastructureIp = target.ip || "0.0.0.0";
        if (target.asn || target.country) {
          await this.db
            .prepare("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .get(`infrastructure:${numericScanId}:${infrastructureIp}`);
        }

        let wasCreated = false;
        let existing = await this.db
          .prepare(
            `
          SELECT id, analysis_phase AS "analysisPhase", analysis_state AS "analysisState"
          FROM targets
          WHERE scan_id = $1 AND host = $2
          FOR UPDATE
        `,
          )
          .get<{ id: number; analysisPhase: AnalysisPhase; analysisState: AnalysisState }>(
            numericScanId,
            host,
          );

        if (!existing) {
          existing = await this.db
            .prepare(
              `
            INSERT INTO targets (
              scan_id, host, ip, priority, scan_status,
              analysis_phase, analysis_state, analysis_confidence, evidence_json
            ) VALUES ($1, $2, $3, $4, 'PROCESSING', $5, $6, $7, $8)
            RETURNING id, analysis_phase AS "analysisPhase", analysis_state AS "analysisState"
          `,
            )
            .get<{ id: number; analysisPhase: AnalysisPhase; analysisState: AnalysisState }>(
              numericScanId,
              host,
              target.ip || "0.0.0.0",
              priority,
              analysisPhase,
              analysisState,
              analysisConfidence,
              evidenceJson,
            );
          wasCreated = true;
        }

        if (!existing) {
          throw new Error(`Could not create target ${host} for scan ${numericScanId}`);
        }

        // La fase nunca retrocede. Dentro de una misma fase, "complete" es terminal:
        // un webhook parcial/duplicado que llegue tarde no puede degradar el resultado.
        // El primer webhook también debe persistir sus campos aunque ya llegue completo.
        if (
          !wasCreated &&
          (analysisPhase < (existing.analysisPhase ?? 0) ||
            (analysisPhase === existing.analysisPhase && existing.analysisState === "complete"))
        ) {
          return false;
        }

        const targetId = existing.id;

        if (hasWhois && rootDomain) {
          const whois = target.whois;
          await this.db
            .prepare(
              `
            INSERT INTO whois_data (
              root_domain, registrar, creationdate, expirationdate, nameservers, raw, emails
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT(root_domain) DO UPDATE SET
              registrar = COALESCE(NULLIF(excluded.registrar, ''), whois_data.registrar),
              creationdate = COALESCE(NULLIF(excluded.creationdate, ''), whois_data.creationdate),
              expirationdate = COALESCE(NULLIF(excluded.expirationdate, ''), whois_data.expirationdate),
              nameservers = COALESCE(NULLIF(excluded.nameservers, '[]'), whois_data.nameservers),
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
              typeof whois?.emails === "string"
                ? whois.emails
                : JSON.stringify(whois?.emails || []),
            );
        }

        const hstsVal = target.http_intel?.security?.hsts;
        const cspVal = target.http_intel?.security?.csp;
        const xfoVal = target.http_intel?.security?.xfo;
        const nosniffVal = target.http_intel?.security?.nosniff;

        await this.db
          .prepare(
            `
          UPDATE targets
          SET ip = COALESCE($1, ip), url = COALESCE($2, url),
              root_domain = COALESCE($3, root_domain), status_code = COALESCE($4, status_code),
              title = COALESCE($5, title), whois_raw = COALESCE($6, whois_raw),
              webserver = COALESCE($7, webserver), cdn = COALESCE($8, cdn),
              action = COALESCE($9, action), priority = COALESCE($10, priority),
              app_status = COALESCE($11, app_status),
              is_server_trustful = COALESCE($12, is_server_trustful),
              hsts = COALESCE($13, hsts), csp = COALESCE($14, csp),
              xfo = COALESCE($15, xfo), nosniff = COALESCE($16, nosniff),
              analysis_phase = $17, analysis_state = $18, analysis_confidence = $19,
              evidence_json = COALESCE($20, evidence_json)
          WHERE id = $21
        `,
          )
          .run(
            target.ip && target.ip !== "0.0.0.0" ? target.ip : null,
            target.url || null,
            rootDomain || null,
            target.status_code && target.status_code >= 100 && target.status_code <= 599
              ? target.status_code
              : null,
            target.title || null,
            whoisRaw,
            target.webserver && target.webserver !== "Desconocido" ? target.webserver : null,
            target.cdn === null || target.cdn === undefined ? null : target.cdn ? 1 : 0,
            target.action ?? null,
            priority,
            appStatus,
            isServerTrustful ? 1 : 0,
            hstsVal == null ? null : hstsVal ? 1 : 0,
            cspVal == null ? null : cspVal ? 1 : 0,
            xfoVal == null ? null : xfoVal ? 1 : 0,
            nosniffVal == null ? null : nosniffVal ? 1 : 0,
            analysisPhase,
            analysisState,
            analysisConfidence,
            evidenceJson,
            targetId,
          );

        if (target.open_ports?.length) {
          await this.db.prepare("DELETE FROM ports WHERE target_id = $1").run(targetId);
          for (const port of target.open_ports) {
            await this.db
              .prepare(
                `
              INSERT INTO ports (target_id, port, protocol, transport, service, version)
              VALUES ($1, $2, $3, $4, $5, $6)
            `,
              )
              .run(
                targetId,
                port.port,
                port.protocol || 1,
                port.transport || 20,
                port.service || "unknown",
                port.version || null,
              );
          }
        }

        if (target.http_stack?.length) {
          await this.db.prepare("DELETE FROM http_stack WHERE target_id = $1").run(targetId);
          for (const technology of target.http_stack) {
            await this.db
              .prepare("INSERT INTO http_stack (target_id, name, version) VALUES ($1, $2, $3)")
              .run(targetId, technology.name, technology.version || null);
          }
        }

        if (target.vulnerabilities && target.vulnerabilities.length > 0) {
          // Limpiamos las vulnerabilidades anteriores de este target para evitar duplicados en re-análisis
          await this.db.prepare("DELETE FROM vulnerabilities WHERE target_id = $1").run(targetId);

          for (const vuln of target.vulnerabilities) {
            await this.db
              .prepare(
                `
              INSERT INTO vulnerabilities (target_id, cve_id, severity, score, description)
              VALUES ($1, $2, $3, $4, $5)
            `,
              )
              .run(
                targetId,
                vuln.cve_id,
                vuln.severity,
                vuln.score ?? null,
                vuln.description || "",
              );
          }
        }

        // Infrastructure is shared by (scan_id, ip), unlike target-specific
        // observations. Acquire its row lock after target, port, stack and CVE writes
        // so the transaction does not hold the shared IP lock during further writes.
        if (target.asn || target.country) {
          await this.db
            .prepare(
              `
            INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, last_updated)
            VALUES ($1, $2, $3, $4, $5, CURRENT_TIMESTAMP)
            ON CONFLICT(scan_id, ip) DO UPDATE SET
              asn = COALESCE(excluded.asn, infrastructure.asn),
              asn_owner = COALESCE(excluded.asn_owner, infrastructure.asn_owner),
              country = COALESCE(excluded.country, infrastructure.country),
              last_updated = CURRENT_TIMESTAMP
          `,
            )
            .run(
              numericScanId,
              target.ip || "0.0.0.0",
              target.asn || null,
              target.asn_owner || null,
              target.country || null,
            );
        }

        return targetId;
      }),
    );
  }

  async saveHttpAttempts(
    scanId: number | bigint,
    host: string,
    attempts: BypassAttempt[],
  ): Promise<number> {
    return this.db.withQueryTiming("webhook.saveHttpAttempts", async () => {
      const target = await this.db
        .prepare("SELECT id FROM targets WHERE scan_id = $1 AND host = $2 LIMIT 1")
        .get<{ id: number }>(Number(scanId), host);
      if (!target || !attempts.length) return 0;

      return this.db.transaction(async (): Promise<number> => {
        let inserted = 0;
        for (const [ordinal, attempt] of attempts.entries()) {
          if (!attempt?.method || attempt.method === "none") continue;
          const statusCode =
            Number.isInteger(attempt.status) && attempt.status >= 100 && attempt.status <= 599
              ? attempt.status
              : null;
          const sizeBytes =
            Number.isFinite(attempt.size) && attempt.size >= 0 ? Math.floor(attempt.size) : null;
          const result = await this.db
            .prepare(
              `
            INSERT INTO http_attempts (
              target_id, ordinal, kind, method, request_header, status_code,
              size_bytes, size_complete, error, attempted_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT(target_id, ordinal) DO NOTHING
          `,
            )
            .run(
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
          inserted += result.changes;
        }
        return inserted;
      });
    });
  }

  async getScanReportData(
    scanId: number,
    tenantId: number,
    userId: number,
    actorTenantId = tenantId,
  ): Promise<ScanReportData | null> {
    const scan = await this.db
      .prepare(
        `
      SELECT s.id, s.tenant_id AS "tenantId", s.organization_id AS "organizationId",
        tn.tenant_type AS "tenantType", s.target_root AS "targetRoot", s.status,
        s.created_at AS "createdAt",
        CASE WHEN EXISTS (
          SELECT 1 FROM tenant_organizations membership
          WHERE membership.tenant_id = $4 AND membership.organization_id = s.organization_id
            AND membership.user_id = $1 AND membership.granted_role = 'internal_owner'
        ) THEN 1 ELSE 0 END AS "internalOwnerAccess",
        COUNT(DISTINCT t.id)::INTEGER AS "totalHosts",
        COUNT(DISTINCT CASE WHEN t.status_code BETWEEN 100 AND 599 THEN t.id END)::INTEGER AS "reachableHosts",
        COUNT(DISTINCT CASE WHEN t.analysis_phase >= 3 THEN t.id END)::INTEGER AS "phase3Hosts",
        COALESCE((SELECT COUNT(*) FROM ports p JOIN targets pt ON pt.id = p.target_id WHERE pt.scan_id = s.id), 0)::INTEGER AS "totalPorts"
      FROM scans s JOIN tenants tn ON tn.id = s.tenant_id
      LEFT JOIN targets t ON t.scan_id = s.id
      WHERE s.id = $2 AND s.tenant_id = $3
        AND (
          s.user_id = $1
          OR EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $4
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $1
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        )
      GROUP BY s.id, tn.tenant_type
    `,
      )
      .get<ScanReportData["scan"]>(userId, scanId, tenantId, actorTenantId);
    if (!scan) return null;

    const targets = await this.db
      .prepare(
        `
      SELECT t.id, t.host, t.ip, t.url, t.status_code AS "statusCode", t.title, t.webserver,
        COALESCE(t.priority, 0) AS priority, COALESCE(t.cdn, 0) AS cdn, t.scan_status AS "scanStatus",
        COALESCE(t.analysis_phase, 0) AS "analysisPhase", COALESCE(t.analysis_state, 'unknown') AS "analysisState",
        COALESCE(t.analysis_confidence, 'unknown') AS "analysisConfidence", t.evidence_json AS "evidenceJson",
        COALESCE(t.hsts, 0) AS hsts, COALESCE(t.csp, 0) AS csp, COALESCE(t.xfo, 0) AS xfo,
        COALESCE(t.nosniff, 0) AS nosniff, t.root_domain AS "rootDomain", w.registrar,
        w.creationdate AS "whoisCreatedAt", w.expirationdate AS "whoisExpiresAt", w.nameservers AS "nameServers",
        i.asn, i.asn_owner AS "asnOwner", i.country, i.region,
        COALESCE(i.iscloud, 0) AS "isCloud", COALESCE(i.isproxy, 0) AS "isProxy",
        COALESCE((SELECT json_agg(json_build_object('port', p.port, 'service', p.service, 'version', p.version,
          'protocol', p.protocol, 'transport', p.transport))::text FROM ports p WHERE p.target_id = t.id), '[]') AS "portsJson",
        COALESCE((SELECT json_agg(json_build_object('name', h.name, 'version', h.version))::text
          FROM http_stack h WHERE h.target_id = t.id), '[]') AS "stackJson",
        COALESCE((SELECT json_agg(json_build_object('ordinal', a.ordinal, 'kind', a.kind, 'method', a.method,
          'requestHeader', a.request_header, 'statusCode', a.status_code, 'sizeBytes', a.size_bytes,
          'sizeComplete', a.size_complete, 'error', a.error, 'attemptedAt', a.attempted_at))::text
          FROM http_attempts a WHERE a.target_id = t.id), '[]') AS "attemptsJson",
        COALESCE((
          SELECT json_agg(json_build_object(
             'cve_id', v.cve_id,
             'severity', v.severity,
             'score', v.score,
             'description', v.description
              ))::text
           FROM vulnerabilities v
           WHERE v.target_id = t.id
        ), '[]') AS "vulnerabilitiesJson"
      FROM targets t LEFT JOIN whois_data w ON w.root_domain = t.root_domain
      LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE t.scan_id = $1 ORDER BY t.priority DESC, t.host ASC
    `,
      )
      .all<ScanReportData["targets"][number]>(scanId);
    const totalChanges = await this.db
      .prepare("SELECT COUNT(*)::INTEGER AS count FROM scan_changes WHERE scan_id = $1")
      .get<{ count: number }>(scanId);
    const changes = await this.db
      .prepare(
        `
      SELECT host, change_type AS "changeType", field_changed AS "fieldChanged",
        old_value AS "oldValue", new_value AS "newValue", created_at AS "createdAt"
      FROM scan_changes WHERE scan_id = $1 ORDER BY id DESC LIMIT 100
    `,
      )
      .all<ScanReportData["changes"][number]>(scanId);
    return { scan, targets, changes, totalChanges: totalChanges?.count ?? 0 };
  }

  async findLastScanByTarget(
    target: string | null | undefined,
    tenantId: number,
    userId: number,
  ): Promise<{
    scanId: number;
    targetRoot: string;
    createdAt: string;
    scanTenantId: number;
  } | null> {
    const row = await this.db
      .prepare(
        `
      SELECT s.id AS "scanId", s.target_root AS "targetRoot", s.created_at AS "createdAt",
        s.tenant_id AS "scanTenantId"
      FROM scans s
      WHERE ($1::TEXT IS NULL OR s.target_root = $1)
        AND (
          (s.tenant_id = $2 AND s.user_id = $3)
          OR EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $2
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $3
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        )
      ORDER BY s.created_at DESC, s.id DESC LIMIT 1
    `,
      )
      .get<{ scanId: number; targetRoot: string; createdAt: string; scanTenantId: number }>(
        target || null,
        tenantId,
        userId,
      );
    return row ?? null;
  }

  async findLastScanByOrganizationId(
    organizationId: number,
    tenantId: number,
    userId: number,
  ): Promise<{
    scanId: number;
    targetRoot: string;
    createdAt: string;
    scanTenantId: number;
  } | null> {
    const row = await this.db
      .prepare(
        `
        SELECT s.id AS "scanId", s.target_root AS "targetRoot", s.created_at AS "createdAt",
          s.tenant_id AS "scanTenantId"
        FROM scans s
        WHERE s.tenant_id = $2
          AND s.organization_id = $1
          AND EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $2
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $3
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        ORDER BY s.created_at DESC, s.id DESC
        LIMIT 1
        `,
      )
      .get<{ scanId: number; targetRoot: string; createdAt: string; scanTenantId: number }>(
        organizationId,
        tenantId,
        userId,
      );
    return row ?? null;
  }

  async getAccessibleScanTenantId(
    scanId: number,
    actorTenantId: number,
    userId: number,
  ): Promise<number | null> {
    const row = await this.db
      .prepare(
        `SELECT s.tenant_id AS "scanTenantId"
         FROM scans s
         WHERE s.id = $1
           AND (
             (s.tenant_id = $2 AND s.user_id = $3)
             OR EXISTS (
               SELECT 1 FROM tenant_organizations membership
               WHERE membership.tenant_id = $2
                 AND membership.organization_id = s.organization_id
                 AND membership.user_id = $3
                 AND membership.granted_role IN ('internal_owner', 'external_auditor')
             )
           )
         LIMIT 1`,
      )
      .get<{ scanTenantId: number }>(scanId, actorTenantId, userId);
    return row?.scanTenantId ?? null;
  }

  async getLatestStreamableScanForUser(
    tenantId: number,
    userId: number,
  ): Promise<{
    scanId: number;
    organizationId: number | null;
    status: "running" | "completed" | "failed";
    targetRoot: string;
    createdAt: Date | string;
    failureReason: string | null;
  } | null> {
    const scan = await this.db
      .prepare(
        `SELECT id AS "scanId", organization_id AS "organizationId", status,
           target_root AS "targetRoot", created_at AS "createdAt",
           failure_reason AS "failureReason"
         FROM scans
         WHERE tenant_id = $1 AND user_id = $2
           AND (
             status = 'running'
             OR (
               status IN ('completed', 'failed')
               AND terminal_event_emitted_at >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
             )
           )
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
      )
      .get<{
        scanId: number;
        organizationId: number | null;
        status: "running" | "completed" | "failed";
        targetRoot: string;
        createdAt: Date | string;
        failureReason: string | null;
      }>(tenantId, userId);
    return scan ?? null;
  }

  async getCurrentActiveScanForUser(
    tenantId: number,
    userId: number,
  ): Promise<{
    id: number;
    tenant_id: number;
    organization_id: number;
    status: string;
    created_at: Date;
    target_root: string;
  } | null> {
    const activeScan = await this.db
      .prepare(
        `
        SELECT id, tenant_id, organization_id, status, created_at, target_root
        FROM scans
        WHERE tenant_id = $1
          AND user_id = $2
          AND status = 'running'
        ORDER BY created_at DESC, id DESC
        LIMIT 1
      `,
      )
      .get<{
        id: number;
        tenant_id: number;
        organization_id: number;
        status: string;
        created_at: Date;
        target_root: string;
      }>(tenantId, userId);

    return activeScan ?? null;
  }

  async recordScanActivity(scanId: number): Promise<boolean> {
    return this.db.withQueryTiming("webhook.recordScanActivity", async () => {
      const result = await this.db
        .prepare(
          "UPDATE scans SET last_activity_at = CURRENT_TIMESTAMP WHERE id = $1 AND status = 'running'",
        )
        .run(scanId);
      return result.changes > 0;
    });
  }

  async requestScanFinalization(
    scanId: number,
    payload: Record<string, unknown>,
  ): Promise<boolean> {
    return this.db.withQueryTiming("webhook.requestScanFinalization", async () => {
      const result = await this.db
        .prepare(
          `UPDATE scans
           SET finalization_requested_at = COALESCE(finalization_requested_at, CURRENT_TIMESTAMP),
               finalization_payload = COALESCE(finalization_payload, $2::jsonb),
               last_activity_at = CURRENT_TIMESTAMP
           WHERE id = $1 AND status = 'running'`,
        )
        .run(scanId, JSON.stringify(payload));
      return result.changes > 0;
    });
  }

  async claimNextScanFinalization(): Promise<ScanFinalizationJob | null> {
    const job = await this.db
      .prepare(
        `WITH candidate AS (
           SELECT id
           FROM scans
           WHERE status IN ('running', 'completed')
             AND finalization_requested_at IS NOT NULL
             AND (
               status = 'running'
               OR delta_attempted_at IS NULL
               OR terminal_event_emitted_at IS NULL
             )
             AND (
               finalization_claimed_at IS NULL
               OR finalization_claimed_at < CURRENT_TIMESTAMP - INTERVAL '2 minutes'
             )
             AND (finalization_retry_at IS NULL OR finalization_retry_at <= CURRENT_TIMESTAMP)
           ORDER BY finalization_requested_at, id
           LIMIT 1
           FOR UPDATE SKIP LOCKED
         )
         UPDATE scans AS scan
         SET finalization_claimed_at = CURRENT_TIMESTAMP,
             finalization_attempts = finalization_attempts + 1,
             last_activity_at = CURRENT_TIMESTAMP
         FROM candidate
         WHERE scan.id = candidate.id
         RETURNING scan.id AS "scanId", scan.tenant_id AS "tenantId",
           scan.user_id AS "userId", scan.finalization_attempts AS attempts,
           scan.status, scan.finalization_payload AS payload`,
      )
      .get<ScanFinalizationJob>();
    return job ?? null;
  }

  async renewScanFinalizationLease(scanId: number): Promise<void> {
    await this.db
      .prepare(
        `UPDATE scans SET finalization_claimed_at = CURRENT_TIMESTAMP
         WHERE id = $1 AND status IN ('running', 'completed')
           AND finalization_requested_at IS NOT NULL`,
      )
      .run(scanId);
  }

  async markScanDeltaAttempted(scanId: number): Promise<void> {
    await this.db
      .prepare(
        `UPDATE scans SET delta_attempted_at = CURRENT_TIMESTAMP,
             finalization_claimed_at = NULL, finalization_retry_at = NULL
         WHERE id = $1 AND status = 'completed'`,
      )
      .run(scanId);
  }

  async markTerminalEventEmitted(scanId: number): Promise<void> {
    await this.db
      .prepare(
        `UPDATE scans SET terminal_event_emitted_at = CURRENT_TIMESTAMP,
             finalization_claimed_at = NULL, finalization_retry_at = NULL
         WHERE id = $1 AND status = 'completed'`,
      )
      .run(scanId);
  }

  async findStaleRunningScans(staleAfterMinutes: number, limit = 100): Promise<StaleRunningScan[]> {
    return this.db
      .prepare(
        `SELECT id AS "scanId", tenant_id AS "tenantId", user_id AS "userId"
         FROM scans
         WHERE status = 'running'
           AND finalization_requested_at IS NULL
           AND COALESCE(last_activity_at, created_at) <
             CURRENT_TIMESTAMP - ($1::int * INTERVAL '1 minute')
         ORDER BY last_activity_at NULLS FIRST, created_at
         LIMIT $2`,
      )
      .all<StaleRunningScan>(staleAfterMinutes, limit);
  }

  async markScanFailed(scanId: number, reason = "scan_failed"): Promise<boolean> {
    return this.db.withQueryTiming("webhook.markScanFailed", async () => {
      const result = await this.db
        .prepare(
          `UPDATE scans
           SET status = 'failed', failure_reason = $2,
               terminal_event_emitted_at = CURRENT_TIMESTAMP,
               finalization_claimed_at = NULL, finalization_retry_at = NULL
           WHERE id = $1 AND status = 'running'`,
        )
        .run(scanId, reason.slice(0, 1000));
      return result.changes > 0;
    });
  }

  async markScanFinalizationAttemptFailed(
    scanId: number,
    maxAttempts: number,
    reason: string,
  ): Promise<"retrying" | "failed"> {
    const row = await this.db
      .prepare(
        `UPDATE scans
         SET status = CASE
               WHEN status = 'running' AND finalization_attempts >= $2 THEN 'failed'
               ELSE status
             END,
             failure_reason = $3,
             terminal_event_emitted_at = CASE
               WHEN status = 'running' AND finalization_attempts >= $2 THEN CURRENT_TIMESTAMP
               ELSE terminal_event_emitted_at
             END,
             finalization_claimed_at = NULL,
             finalization_retry_at = CASE
               WHEN status = 'running' AND finalization_attempts >= $2 THEN NULL
               ELSE CURRENT_TIMESTAMP + (LEAST(finalization_attempts, 15) * INTERVAL '1 minute')
             END
         WHERE id = $1 AND status IN ('running', 'completed')
         RETURNING status`,
      )
      .get<{ status: "running" | "completed" | "failed" }>(
        scanId,
        maxAttempts,
        reason.slice(0, 1000),
      );
    return row?.status === "failed" ? "failed" : "retrying";
  }

  async getLatestCompletedOrganizationsForUser(
    tenantId: number,
    userId: number,
  ): Promise<
    Array<{
      organizationId: number;
      organizationName: string | null;
      targetRoot: string;
      scanId: number;
      createdAt: Date;
    }>
  > {
    return this.db
      .prepare(
        `WITH ranked_scans AS (
           SELECT s.organization_id AS "organizationId", o.name AS "organizationName",
             s.target_root AS "targetRoot", s.id AS "scanId", s.created_at AS "createdAt",
             ROW_NUMBER() OVER (
               PARTITION BY s.organization_id
               ORDER BY s.created_at DESC, s.id DESC
             ) AS scan_rank
           FROM scans s
           LEFT JOIN organizations o ON o.id = s.organization_id
           INNER JOIN tenant_organizations membership
           ON membership.tenant_id = $1
           AND membership.organization_id = s.organization_id
           AND membership.user_id = $2
           AND membership.granted_role IN ('internal_owner', 'external_auditor')
         WHERE s.tenant_id = $1
           AND s.status = 'completed' AND s.organization_id IS NOT NULL
         )
         SELECT "organizationId", "organizationName", "targetRoot", "scanId", "createdAt"
         FROM ranked_scans
         WHERE scan_rank = 1
         ORDER BY "createdAt" DESC, "scanId" DESC
         LIMIT 5`,
      )
      .all<{
        organizationId: number;
        organizationName: string | null;
        targetRoot: string;
        scanId: number;
        createdAt: Date;
      }>(tenantId, userId);
  }

  async findTargetsMetadataByScanId(
    scanId: number,
    tenantId: number,
    page = 1,
    limit = 50,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
    ip?: string,
  ): Promise<
    Array<{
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
      hsts: boolean | null;
      csp: boolean | null;
      xfo: boolean | null;
      nosniff: boolean | null;
      analysisPhase: AnalysisPhase;
      analysisState: AnalysisState;
      analysisConfidence: AnalysisConfidence;
      evidenceJson: string | null;
      vulnerabilitiesJson: string;
      open_ports_raw: string;
      http_stack_raw: string;
      attempts_raw: string;
    }>
  > {
    const offset = (page - 1) * limit;
    const predicate = buildScanTargetPredicate(scanId, tenantId, filters, ip);
    const limitPlaceholder = `$${predicate.parameters.length + 1}`;
    const offsetPlaceholder = `$${predicate.parameters.length + 2}`;

    return this.db
      .prepare(
        `
      SELECT t.id, t.scan_id AS "scanId", t.host AS target, t.ip, i.asn,
        COALESCE(t.status_code, 0) AS "statusCode", t.url, t.scan_status AS status, t.priority,
        COALESCE(t.webserver, 'Desconocido') AS webserver, t.hsts, t.csp, t.xfo, t.nosniff,
        COALESCE(t.analysis_phase, 0) AS "analysisPhase", COALESCE(t.analysis_state, 'partial') AS "analysisState",
        COALESCE(t.analysis_confidence, 'low') AS "analysisConfidence", t.evidence_json AS "evidenceJson",
        COALESCE((SELECT json_agg(json_build_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport,
          'service', p.service, 'version', p.version))::text FROM ports p WHERE p.target_id = t.id), '[]') AS open_ports_raw,
        COALESCE((SELECT json_agg(json_build_object('name', h.name, 'version', h.version))::text
          FROM http_stack h WHERE h.target_id = t.id), '[]') AS http_stack_raw,
        COALESCE((SELECT json_agg(json_build_object('ordinal', a.ordinal, 'kind', a.kind, 'method', a.method,
          'requestHeader', a.request_header, 'statusCode', a.status_code, 'sizeBytes', a.size_bytes,
          'sizeComplete', a.size_complete, 'error', a.error, 'attemptedAt', a.attempted_at))::text
          FROM http_attempts a WHERE a.target_id = t.id), '[]') AS attempts_raw,
        COALESCE((
          SELECT json_agg(json_build_object(
             'cve_id', v.cve_id,
             'severity', v.severity,
             'score', v.score,
             'description', v.description
              ))::text
           FROM vulnerabilities v
           WHERE v.target_id = t.id
        ), '[]') AS "vulnerabilitiesJson"
      FROM targets t LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      JOIN scans s ON s.id = t.scan_id WHERE ${predicate.where}
      ORDER BY t.priority DESC, t.host ASC
      LIMIT ${limitPlaceholder} OFFSET ${offsetPlaceholder}
    `,
      )
      .all(...predicate.parameters, limit, offset);
  }

  async countTargetsByScanId(
    scanId: number,
    tenantId: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
    ip?: string,
  ): Promise<number> {
    const predicate = buildScanTargetPredicate(scanId, tenantId, filters, ip);
    const row = await this.db
      .prepare(
        `SELECT COUNT(*)::INTEGER AS count
         FROM targets t
         JOIN scans s ON s.id = t.scan_id
         LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
         WHERE ${predicate.where}`,
      )
      .get<{ count: number }>(...predicate.parameters);
    return row?.count ?? 0;
  }

  async getScanFilterOptions(
    scanId: number,
    tenantId: number,
  ): Promise<{ httpStatus: number[]; Ports: number[]; ASN: string[]; webTechStack: string[] }> {
    const row = await this.db
      .prepare(
        `SELECT
          ARRAY(SELECT DISTINCT COALESCE(t.status_code, 0)::INTEGER
            FROM targets t WHERE t.scan_id = s.id ORDER BY 1) AS "httpStatus",
          ARRAY(SELECT DISTINCT p.port::INTEGER
            FROM ports p JOIN targets t ON t.id = p.target_id
            WHERE t.scan_id = s.id ORDER BY 1) AS "Ports",
          ARRAY(SELECT DISTINCT i.asn
            FROM infrastructure i
            WHERE i.scan_id = s.id AND NULLIF(BTRIM(i.asn), '') IS NOT NULL
            ORDER BY i.asn) AS "ASN",
          ARRAY(SELECT DISTINCT tech.value FROM (
            SELECT NULLIF(BTRIM(t.webserver), '') AS value
            FROM targets t
            WHERE t.scan_id = s.id AND NULLIF(BTRIM(t.webserver), '') IS NOT NULL
              AND LOWER(BTRIM(t.webserver)) <> 'desconocido'
            UNION
            SELECT NULLIF(BTRIM(CONCAT_WS(' ', h.name, h.version)), '') AS value
            FROM http_stack h JOIN targets t ON t.id = h.target_id
            WHERE t.scan_id = s.id
          ) tech WHERE tech.value IS NOT NULL ORDER BY tech.value) AS "webTechStack"
         FROM scans s WHERE s.id = $1 AND s.tenant_id = $2`,
      )
      .get<{ httpStatus: number[]; Ports: number[]; ASN: string[]; webTechStack: string[] }>(
        scanId,
        tenantId,
      );

    return {
      httpStatus: row?.httpStatus ?? [],
      Ports: row?.Ports ?? [],
      ASN: row?.ASN ?? [],
      webTechStack: row?.webTechStack ?? [],
    };
  }

  async findIpGroupsByScanId(
    scanId: number,
    tenantId: number,
    page: number,
    limit: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
  ): Promise<Array<{ ip: string; subdomainCount: number; asn: string | null }>> {
    const predicate = buildScanTargetPredicate(scanId, tenantId, filters);
    const parameters = [...predicate.parameters, limit, (page - 1) * limit];
    const limitPlaceholder = `$${predicate.parameters.length + 1}`;
    const offsetPlaceholder = `$${predicate.parameters.length + 2}`;

    return this.db
      .prepare(
        `SELECT t.ip, COUNT(DISTINCT t.host)::INTEGER AS "subdomainCount", MAX(i.asn) AS asn
         FROM targets t
         JOIN scans s ON s.id = t.scan_id
         LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
         WHERE ${predicate.where} AND t.ip IS NOT NULL AND t.ip <> '' AND t.ip <> '0.0.0.0'
         GROUP BY t.ip
         ORDER BY "subdomainCount" DESC, t.ip ASC
         LIMIT ${limitPlaceholder} OFFSET ${offsetPlaceholder}`,
      )
      .all<{ ip: string; subdomainCount: number; asn: string | null }>(...parameters);
  }

  async countIpGroupsByScanId(
    scanId: number,
    tenantId: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
  ): Promise<number> {
    const predicate = buildScanTargetPredicate(scanId, tenantId, filters);
    const row = await this.db
      .prepare(
        `SELECT COUNT(*)::INTEGER AS count FROM (
           SELECT t.ip
           FROM targets t
           JOIN scans s ON s.id = t.scan_id
           LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
           WHERE ${predicate.where} AND t.ip IS NOT NULL AND t.ip <> '' AND t.ip <> '0.0.0.0'
           GROUP BY t.ip
         ) ip_groups`,
      )
      .get<{ count: number }>(...predicate.parameters);
    return row?.count ?? 0;
  }

  async countAssetsInPreviousScan(
    target: string,
    currentScanId: number,
    scanTenantId: number,
    actorTenantId: number,
    userId: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
  ): Promise<number> {
    const previous = await this.db
      .prepare(
        `
      SELECT s.id, s.tenant_id AS "scanTenantId"
      FROM scans s
      WHERE s.target_root = $1 AND s.id < $2
        AND (
          (s.tenant_id = $3 AND s.user_id = $5)
          OR EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $4
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $5
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        )
      ORDER BY s.created_at DESC, s.id DESC LIMIT 1
    `,
      )
      .get<{ id: number; scanTenantId: number }>(
        target,
        currentScanId,
        scanTenantId,
        actorTenantId,
        userId,
      );
    if (!previous) return 0;
    return this.countTargetsByScanId(previous.id, previous.scanTenantId, filters);
  }

  async getUnenrichedUniqueIps(scanId: number): Promise<string[]> {
    const rows = await this.db
      .prepare(
        `
      SELECT t.ip FROM targets t
      LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE t.scan_id = $1 AND t.ip IS NOT NULL AND t.ip != '0.0.0.0' AND t.ip != ''
        AND COALESCE(i.ip_api_enriched, 0) = 0
      GROUP BY t.ip
    `,
      )
      .all<{ ip: string }>(scanId);
    return rows.map((row): string => row.ip);
  }

  async hasScanDeltaBeenAttempted(scanId: number): Promise<boolean> {
    const row = await this.db
      .prepare("SELECT delta_attempted_at FROM scans WHERE id = $1")
      .get<{ delta_attempted_at: Date | null }>(scanId);
    return row?.delta_attempted_at != null;
  }

  async getScanStatus(scanId: number): Promise<string | null> {
    const row = await this.db
      .prepare("SELECT status FROM scans WHERE id = $1")
      .get<{ status: string }>(scanId);
    return row?.status ?? null;
  }

  async getScanSummaryTargets(scanId: number): Promise<
    Array<{
      priority: number;
      webserver: string | null;
      hsts: number | null;
      csp: number | null;
      xfo: number | null;
      nosniff: number | null;
      openPortsCount: number;
    }>
  > {
    return this.db
      .prepare(
        `
        SELECT
          COALESCE(t.priority, 0)::INTEGER AS priority,
          t.webserver,
          t.hsts,
          t.csp,
          t.xfo,
          t.nosniff,
          (SELECT COUNT(*)::INTEGER FROM ports p WHERE p.target_id = t.id) AS "openPortsCount"
        FROM targets t
        WHERE t.scan_id = $1
      `,
      )
      .all(scanId);
  }

  async getTargetsForFinalization(scanId: number): Promise<FinalizationTarget[]> {
    return this.db
      .prepare(
        `
      SELECT t.id, t.scan_id AS "scanId", t.host, t.ip, COALESCE(t.status_code, 0) AS "statusCode",
        t.title, t.webserver, COALESCE(t.cdn, 0) AS cdn, COALESCE(t.infra_type, 0) AS "infraType",
        COALESCE(t.priority, 0) AS priority, COALESCE(t.app_status, 0) AS "appStatus",
        COALESCE(t.hsts, 0) AS hsts, COALESCE(t.csp, 0) AS csp, COALESCE(t.xfo, 0) AS xfo,
        COALESCE(t.nosniff, 0) AS nosniff, COALESCE(t.analysis_phase, 0) AS "analysisPhase",
        COALESCE(t.analysis_state, 'partial') AS "analysisState",
        COALESCE(t.analysis_confidence, 'low') AS "analysisConfidence", t.evidence_json AS "evidenceJson",
        COALESCE((SELECT json_agg(json_build_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport,
          'service', p.service, 'version', p.version))::text FROM ports p WHERE p.target_id = t.id), '[]') AS "openPortsJson",
        COALESCE((SELECT json_agg(json_build_object('name', h.name, 'version', h.version))::text
          FROM http_stack h WHERE h.target_id = t.id), '[]') AS "httpStackJson",
        COALESCE(i.iscloud, 0) = 1 AS "infraCloud", COALESCE(i.isproxy, 0) = 1 AS "infraProxy"
      FROM targets t LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE t.scan_id = $1
    `,
      )
      .all<FinalizationTarget>(scanId);
  }

  async finalizeScan(scanId: number, updates: FinalizationTarget[]): Promise<void> {
    await this.db.transaction(async (): Promise<void> => {
      for (const update of updates) {
        await this.db
          .prepare(
            `
          UPDATE targets SET infra_type = $1, priority = $2, analysis_phase = $3,
            analysis_state = $4, scan_status = 'DONE'
          WHERE id = $5 AND scan_id = $6
        `,
          )
          .run(
            update.infraType,
            update.priority,
            update.analysisPhase,
            update.analysisState,
            update.id,
            scanId,
          );
        // 2. Limpiamos vulnerabilidades viejas de este target para evitar duplicados
        await this.db.prepare("DELETE FROM vulnerabilities WHERE target_id = $1").run(update.id);

        // 3. Insertamos las nuevas vulnerabilidades si el target tiene alguna
        if (update.vulnerabilities && update.vulnerabilities.length > 0) {
          for (const vuln of update.vulnerabilities) {
            await this.db
              .prepare(
                `
              INSERT INTO vulnerabilities (target_id, cve_id, severity, score, description)
              VALUES ($1, $2, $3, $4, $5)
            `,
              )
              .run(
                update.id,
                vuln.cve_id,
                vuln.severity,
                vuln.score ?? null,
                vuln.description || "",
              );
          }
        }
      }
      await this.db
        .prepare(
          `UPDATE scans
           SET status = 'completed', finalization_claimed_at = NULL,
               finalization_retry_at = NULL
           WHERE id = $1 AND status = 'running'`,
        )
        .run(scanId);
    });
  }

  async propagateIpIntelligence(scanId: number, ip: string, data: ASNIntel): Promise<void> {
    const asn = data.as?.match(/^AS\d+/i)?.[0] || data.as || null;
    await this.db.transaction(async (): Promise<void> => {
      // Use the same scan/IP lock as webhook infrastructure UPSERTs.
      await this.db
        .prepare("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .get(`infrastructure:${scanId}:${ip}`);

      await this.db
        .prepare(
          `
      INSERT INTO infrastructure (
        scan_id, ip, asn, asn_owner, org, country, asname, region, hosting, iscloud, isproxy,
        reverse, ip_api_enriched, ip_api_enriched_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 1, CURRENT_TIMESTAMP)
      ON CONFLICT(scan_id, ip) DO UPDATE SET
        asn = EXCLUDED.asn, asn_owner = EXCLUDED.asn_owner, org = EXCLUDED.org,
        country = EXCLUDED.country, asname = EXCLUDED.asname, region = EXCLUDED.region,
        hosting = EXCLUDED.hosting, iscloud = EXCLUDED.iscloud, isproxy = EXCLUDED.isproxy,
        reverse = EXCLUDED.reverse, ip_api_enriched = 1,
        ip_api_enriched_at = CURRENT_TIMESTAMP, last_updated = CURRENT_TIMESTAMP
    `,
        )
        .run(
          scanId,
          ip,
          asn,
          data.as || data.asname || null,
          data.org || null,
          data.country || null,
          data.asname || null,
          data.regionName || null,
          data.hosting !== null ? (data.hosting ? 1 : 0) : null,
          data.hosting === true || data.isCloud === true ? 1 : data.isCloud === null ? null : 0,
          data.proxy !== null ? (data.proxy ? 1 : 0) : null,
          data.reverse || null,
        );
    });
  }

  async getRecentScansHistory(
    tenantId: number,
    userId: number,
    targetRoot: string,
    limit = 5,
  ): Promise<
    Array<{
      id: number;
      createdAt: Date;
      added: number;
      removed: number;
      mutated: number;
    }>
  > {
    return this.db
      .prepare(
        `
      SELECT s.id, s.created_at AS "createdAt",
        COUNT(CASE WHEN sc.change_type = 1 THEN 1 END)::INTEGER AS added,
        COUNT(CASE WHEN sc.change_type = 2 THEN 1 END)::INTEGER AS removed,
        COUNT(CASE WHEN sc.change_type = 3 THEN 1 END)::INTEGER AS mutated
      FROM scans s LEFT JOIN scan_changes sc ON s.id = sc.scan_id
      WHERE s.target_root = $1 AND s.status = 'completed'
        AND (
          (s.tenant_id = $2 AND s.user_id = $3)
          OR EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $2
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $3
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        )
      GROUP BY s.id, s.created_at ORDER BY s.created_at DESC LIMIT $4
    `,
      )
      .all(targetRoot, tenantId, userId, limit);
  }

  async getTargetBaseInfo(
    targetId: number,
    actorTenantId: number,
    userId: number,
  ): Promise<TargetBaseInfo | null> {
    const row = await this.db
      .prepare(
        `
      SELECT t.id, s.tenant_id AS "scanTenantId", t.host, t.ip,
        COALESCE(t.title, '') AS title, t.whois_raw AS "whoisRaw",
        COALESCE(t.status_code, 0) AS "statusCode", COALESCE(t.webserver, 'Desconocido') AS webserver,
        COALESCE(t.app_status, 0) AS "appStatus", COALESCE(t.priority, 0) AS priority,
        COALESCE(t.cdn, 0) AS cdn, COALESCE(t.root_domain, '') AS "rootDomain",
        t.hsts, t.csp, t.xfo, t.nosniff,
        COALESCE(t.analysis_phase, 0) AS "analysisPhase", COALESCE(t.analysis_state, 'partial') AS "analysisState",
        COALESCE(t.analysis_confidence, 'low') AS "analysisConfidence", t.evidence_json AS "evidenceJson"
      FROM targets t JOIN scans s ON t.scan_id = s.id
      WHERE t.id = $1 AND (
        (s.tenant_id = $2 AND s.user_id = $3)
        OR EXISTS (
          SELECT 1 FROM tenant_organizations membership
          WHERE membership.tenant_id = $2
            AND membership.organization_id = s.organization_id
            AND membership.user_id = $3
            AND membership.granted_role IN ('internal_owner', 'external_auditor')
        )
      ) LIMIT 1
    `,
      )
      .get<TargetBaseRow>(targetId, actorTenantId, userId);
    if (!row) return null;
    return {
      ...row,
      rootDomain: row.rootDomain || row.host.split(".").slice(-2).join("."),
      cdn: Number(row.cdn),
      hsts: row.hsts !== null && row.hsts !== undefined ? Boolean(row.hsts) : null,
      csp: row.csp !== null && row.csp !== undefined ? Boolean(row.csp) : null,
      xfo: row.xfo !== null && row.xfo !== undefined ? Boolean(row.xfo) : null,
      nosniff: row.nosniff !== null && row.nosniff !== undefined ? Boolean(row.nosniff) : null,
    };
  }

  async getPortsByTarget(targetId: number): Promise<Array<OpenPort>> {
    return this.db
      .prepare(
        `SELECT port, service, version, protocol, transport FROM ports
      WHERE target_id = $1 ORDER BY port ASC`,
      )
      .all(targetId);
  }

  async getHttpStackByTarget(targetId: number): Promise<
    Array<{
      name: string;
      version: string | null;
    }>
  > {
    return this.db
      .prepare(`SELECT name, version FROM http_stack WHERE target_id = $1 ORDER BY name ASC`)
      .all(targetId);
  }

  async getInfraByIp(ip: string, tenantId: number): Promise<HostDetailInfans | null> {
    const row = await this.db
      .prepare(
        `
      SELECT i.asn, i.asn_owner AS "asnOwner", i.org, i.country, i.asname, i.region,
        i.hosting, i.iscloud AS "isCloud", i.isproxy AS "isProxy", i.reverse,
        i.last_updated AS "lastUpdated"
      FROM infrastructure i JOIN scans s ON i.scan_id = s.id
      WHERE i.ip = $1 AND s.tenant_id = $2 ORDER BY i.last_updated DESC LIMIT 1
    `,
      )
      .get<{
        asn: string;
        asnOwner: string;
        org: string;
        country: string;
        asname: string;
        region: string;
        hosting: 0 | 1 | null;
        isCloud: 0 | 1 | null;
        isProxy: 0 | 1 | null;
        reverse: string;
        lastUpdated: string;
      }>(ip, tenantId);
    if (!row) return null;
    return {
      ...row,
      hosting: row.hosting !== null ? Boolean(row.hosting) : null,
      isCloud: row.isCloud !== null ? Boolean(row.isCloud) : null,
      isProxy: row.isProxy !== null ? Boolean(row.isProxy) : null,
    };
  }

  async getWhoisByRootDomain(rootDomain: string, tenantId: number): Promise<WhoisIntel | null> {
    const row = await this.db
      .prepare(
        `
      SELECT w.registrar, w.creationdate AS "creationDate", w.expirationdate AS "expirationDate",
        w.nameservers AS "nameServers", w.emails, w.raw
      FROM whois_data w JOIN targets t ON w.root_domain = t.root_domain
      JOIN scans s ON t.scan_id = s.id
      WHERE w.root_domain = $1 AND s.tenant_id = $2 LIMIT 1
    `,
      )
      .get<{
        registrar: string | null;
        creationDate: string | null;
        expirationDate: string | null;
        nameServers: string | null;
        emails: string | null;
        raw: string | null;
      }>(rootDomain, tenantId);
    if (!row) return null;
    const parseList = (value: string | null): string[] => {
      if (!value) return [];
      try {
        const parsed: unknown = JSON.parse(value);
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
    scanTenantId: number,
    actorTenantId: number,
    userId: number,
    limit = 5,
  ): Promise<
    Array<{
      changeType: 1 | 2 | 3;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>
  > {
    return this.db
      .prepare(
        `
      SELECT sc.change_type AS "changeType", sc.field_changed AS "fieldChanged",
        sc.old_value AS "oldValue", sc.new_value AS "newValue", sc.created_at AS "createdAt"
      FROM scan_changes sc JOIN scans s ON sc.scan_id = s.id
      WHERE sc.host = $1 AND s.tenant_id = $2
        AND (
          s.user_id = $4
          OR EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $3
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $4
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        )
      ORDER BY sc.created_at DESC LIMIT $5
    `,
      )
      .all(host, scanTenantId, actorTenantId, userId, limit);
  }

  async getRelatedHostsByIp(
    ip: string,
    currentTargetId: number,
    scanTenantId: number,
    actorTenantId: number,
    userId: number,
    limit = 10,
  ): Promise<Array<{ host: string }>> {
    return this.db
      .prepare(
        `
      SELECT t.host FROM targets t JOIN scans s ON t.scan_id = s.id
      WHERE t.ip = $1 AND t.id != $2 AND s.tenant_id = $3
        AND (
          s.user_id = $5
          OR EXISTS (
            SELECT 1 FROM tenant_organizations membership
            WHERE membership.tenant_id = $4
              AND membership.organization_id = s.organization_id
              AND membership.user_id = $5
              AND membership.granted_role IN ('internal_owner', 'external_auditor')
          )
        )
      GROUP BY t.host LIMIT $6
    `,
      )
      .all(ip, currentTargetId, scanTenantId, actorTenantId, userId, limit);
  }

  async createScan(tenantId: number, organizationId: number, targetRoot: string): Promise<number> {
    const row = await this.db
      .prepare(
        `
      INSERT INTO scans (tenant_id, organization_id, target_root, created_at, status)
      VALUES ($1, $2, $3, CURRENT_TIMESTAMP, 'running') RETURNING id
    `,
      )
      .get<{ id: number }>(tenantId, organizationId, targetRoot);
    if (!row) throw new Error("PostgreSQL no devolvió el ID del scan creado");
    return row.id;
  }

  async createScanWithOptionalUser(
    tenantId: number,
    organizationId: number,
    targetRoot: string,
    userId?: number,
  ): Promise<number> {
    if (typeof userId === "number") {
      const row = await this.db
        .prepare(
          `
        INSERT INTO scans (tenant_id, organization_id, user_id, target_root, created_at, status)
        VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP, 'running') RETURNING id
      `,
        )
        .get<{ id: number }>(tenantId, organizationId, userId, targetRoot);
      if (!row) throw new Error("PostgreSQL no devolvió el ID del scan creado");
      return row.id;
    }
    return this.createScan(tenantId, organizationId, targetRoot);
  }

  async getScanOwnerUserId(scanId: number): Promise<number | null> {
    return this.db.withQueryTiming("webhook.getScanOwnerUserId", async () => {
      const row = await this.db
        .prepare("SELECT user_id FROM scans WHERE id = $1")
        .get<{ user_id: number | null }>(scanId);
      return row?.user_id ?? null;
    });
  }

  async belongsToTenantAndOrganization(
    scanId: number,
    tenantId: number,
    organizationId: number,
  ): Promise<boolean> {
    return this.db.withQueryTiming("webhook.validateScanContext", async () => {
      const row = await this.db
        .prepare(
          `
        SELECT 1 AS valid FROM scans WHERE id = $1 AND tenant_id = $2 AND organization_id = $3 LIMIT 1
      `,
        )
        .get(scanId, tenantId, organizationId);
      return Boolean(row);
    });
  }
  async getCveByServer(webserver: string): Promise<CachedCveEntry | undefined> {
    const cachedEntry = await this.db
      .prepare(
        `
      SELECT vulnerabilities, updated_at
      FROM banner_cve_cache
      WHERE webserver = $1
        AND updated_at >= NOW() - INTERVAL '24 hours'
    `,
      )
      .get(webserver);

    if (!cachedEntry) return undefined;

    return parseCachedCveEntry(cachedEntry);
  }
  async writeCveCacheByServer(
    webserver: string,
    uniqueVulnerabilities: VulnerabilityRecord[],
  ): Promise<{ changes: number }> {
    const writeCve = await this.db
      .prepare(
        `
      INSERT INTO banner_cve_cache (webserver, vulnerabilities, updated_at)
      VALUES ($1, $2, CURRENT_TIMESTAMP)
      ON CONFLICT(webserver) DO UPDATE SET
        vulnerabilities = excluded.vulnerabilities,
        updated_at = CURRENT_TIMESTAMP
    `,
      )
      .run(webserver, JSON.stringify(uniqueVulnerabilities));
    return writeCve;
  }
  async getUniqueWebservers(): Promise<string[]> {
    const rows = await this.db
      .prepare(
        `
    SELECT DISTINCT webserver
    FROM targets
    WHERE webserver IS NOT NULL
      AND webserver != ''
      AND webserver NOT LIKE '%desconocido%'
  `,
      )
      .all();

    return rows.map((r): string => parseWebserverRow(r));
  }

  async enqueueWebhookEvent(input: {
    eventId: string;
    tenantId: number;
    organizationId: number;
    scanId: number;
    body: RadarWebhookRequest;
  }): Promise<boolean> {
    const result = await this.db
      .prepare(
        `INSERT INTO webhook_event_receipts (
          event_id, tenant_id, organization_id, scan_id, payload, status
        ) VALUES ($1, $2, $3, $4, $5::jsonb, 'pending')
        ON CONFLICT (event_id) DO NOTHING`,
      )
      .run(input.eventId, input.tenantId, input.organizationId, input.scanId, input.body);

    return result.changes > 0;
  }

  async claimNextWebhookEvent(): Promise<{
    eventId: string;
    tenantId: number;
    organizationId: number;
    scanId: number;
    body: RadarWebhookRequest;
    attempts: number;
  } | null> {
    return this.db.transaction(async () => {
      const job = await this.db
        .prepare(
          `SELECT
            current_event.event_id AS "eventId",
            current_event.tenant_id AS "tenantId",
            current_event.organization_id AS "organizationId",
            current_event.scan_id AS "scanId",
            current_event.payload AS body,
            current_event.attempts
          FROM webhook_event_receipts AS current_event
          WHERE (
            (
              current_event.status = 'pending'
              AND (current_event.retry_at IS NULL OR current_event.retry_at <= CURRENT_TIMESTAMP)
            ) OR (
              current_event.status = 'processing'
              AND current_event.locked_until <= CURRENT_TIMESTAMP
            )
          )
          AND (
            current_event.payload->>'event' = 'scan:heartbeat'
            OR NOT EXISTS (
              SELECT 1
              FROM webhook_event_receipts AS earlier_event
              WHERE earlier_event.scan_id = current_event.scan_id
                AND earlier_event.queue_order < current_event.queue_order
                AND earlier_event.status IN ('pending', 'processing')
                AND earlier_event.payload->>'event' <> 'scan:heartbeat'
                AND (
                  current_event.payload->'payload'->>'host' IS NULL
                  OR earlier_event.payload->'payload'->>'host' = current_event.payload->'payload'->>'host'
                )
            )
          )
          ORDER BY current_event.queue_order ASC
          LIMIT 1
          FOR UPDATE OF current_event SKIP LOCKED`,
        )
        .get<{
          eventId: string;
          tenantId: number;
          organizationId: number;
          scanId: number;
          body: RadarWebhookRequest | string;
          attempts: number;
        }>();

      if (!job) return null;

      await this.db
        .prepare(
          `UPDATE webhook_event_receipts
          SET status = 'processing',
              attempts = attempts + 1,
              locked_until = CURRENT_TIMESTAMP + INTERVAL '2 minutes'
          WHERE event_id = $1`,
        )
        .run(job.eventId);

      const body =
        typeof job.body === "string" ? (JSON.parse(job.body) as RadarWebhookRequest) : job.body;

      return {
        ...job,
        body,
        attempts: job.attempts + 1,
      };
    });
  }

  async markWebhookEventProcessed(eventId: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE webhook_event_receipts
        SET status = 'processed',
            processed_at = CURRENT_TIMESTAMP,
            retry_at = NULL,
            locked_until = NULL,
            last_error = NULL
        WHERE event_id = $1`,
      )
      .run(eventId);
    await this.db
      .prepare(
        `DELETE FROM webhook_event_receipts
        WHERE received_at < CURRENT_TIMESTAMP - INTERVAL '1 day'
          AND status IN ('processed', 'failed')`,
      )
      .run();
  }

  async retryWebhookEvent(
    eventId: string,
    error: string,
    permanentFailure: boolean,
    maxAttempts: number,
  ): Promise<"pending" | "failed"> {
    const row = await this.db
      .prepare(
        `UPDATE webhook_event_receipts
        SET status = CASE
              WHEN $2 OR attempts >= $3 THEN 'failed'
              ELSE 'pending'
            END,
            retry_at = CASE
              WHEN $2 OR attempts >= $3 THEN NULL
              ELSE CURRENT_TIMESTAMP + (LEAST(30, POWER(2, attempts)) * INTERVAL '1 second')
            END,
            locked_until = NULL,
            last_error = $4,
            processed_at = CASE
              WHEN $2 OR attempts >= $3 THEN CURRENT_TIMESTAMP
              ELSE NULL
            END
        WHERE event_id = $1
        RETURNING status`,
      )
      .get<{ status: "pending" | "failed" }>(
        eventId,
        permanentFailure,
        maxAttempts,
        error.slice(0, 1000),
      );

    return row?.status ?? "failed";
  }
}
