import type { PostgresDatabase, QueryRow } from "../../infra/postgres";
import type {
  GrantedRole,
  MemberDTO,
  OrganizationMemberRole,
  OrganizationRow,
  UserOrganizationMembership,
  UserStatus,
} from "../types";
import type {
  CveInventoryItem,
  CveInventoryQuery,
  CveInventorySummary,
  CveSeverity,
  InventoryAffectedTarget,
} from "./cveInventory.types";
import type { ActionableFindingsPageQuery } from "./actionableFindings.types";
import type { InfrastructureMapRepositoryResult, InfrastructureMapResponse } from "./infrastructureMap.types";
import { ACTIONABLE_EXPOSURE_PORTS } from "../scanner/domain/heuristics/calculateExposure";

function parseUserOrganizationByDomain(row: QueryRow): UserOrganizationMembership {
  if (
    typeof row.organization_id !== "number" ||
    typeof row.root_domain !== "string" ||
    typeof row.verified !== "number" ||
    typeof row.granted_role !== "string"
  ) {
    throw new Error("[REPOSITORY ERROR] Fila inválida en findUserOrganizationByDomain");
  }

  return {
    organization_id: row.organization_id,
    root_domain: row.root_domain,
    verified: row.verified,
    granted_role: row.granted_role,
  };
}
const GRANTED_ROLE: readonly GrantedRole[] = [
  "banned",
  "external_auditor",
  "internal_owner",
  "viewer",
];
function isGrantedRole(value: unknown): value is GrantedRole {
  return typeof value == "string" && (GRANTED_ROLE as readonly string[]).includes(value);
}

function parseOrganizationRow(row: QueryRow): OrganizationRow {
  if (
    typeof row.id !== "number" ||
    typeof row.name !== "string" ||
    typeof row.rootDomain !== "string" ||
    (row.verification_token !== null && typeof row.verification_token !== "string") ||
    typeof row.verified !== "number"
  ) {
    throw new Error("[REPOSITORY ERROR] Fila inválida en OrganizationRow");
  }

  return {
    id: row.id,
    name: row.name,
    rootDomain: row.rootDomain,
    verification_token: row.verification_token,
    verified: row.verified,
  };
}

function parseOrganizationMemberRole(row: QueryRow): OrganizationMemberRole {
  if (
    !isGrantedRole(row.grantedRole) ||
    typeof row.orgDomain !== "string" ||
    typeof row.organizationId !== "number"
  ) {
    throw new Error("[REPOSITORY ERROR] Fila inválida en getMemberRole");
  }

  return {
    grantedRole: row.grantedRole,
    orgDomain: row.orgDomain,
    organizationId: row.organizationId,
  };
}

function filterActionableDeltaValue(field: string | null, value: string | null): string | null {
  if (value === null || (field !== "ports" && field !== "vulnerabilities")) return value;

  try {
    const parsed: unknown = JSON.parse(value);
    if (!Array.isArray(parsed)) return null;

    const filtered = parsed.filter((item: unknown): boolean => {
      if (typeof item !== "object" || item === null) return false;

      if (field === "ports" && "port" in item) {
        return typeof item.port === "number" && ACTIONABLE_EXPOSURE_PORTS.includes(item.port);
      }

      if (field === "vulnerabilities" && "severity" in item) {
        return (
          typeof item.severity === "string" &&
          ["CRITICAL", "HIGH"].includes(item.severity.toUpperCase())
        );
      }

      return false;
    });

    return JSON.stringify(filtered);
  } catch {
    return null;
  }
}

export class PostgresOrganizationRepository {
  constructor(private db: PostgresDatabase) {}

  async findByDomain(domain: string): Promise<OrganizationRow | null> {
    const sql = `
      SELECT id, name, root_domain AS "rootDomain", verification_token, verified
      FROM organizations
      WHERE root_domain = $1
    `;

    const result = await this.db.query(sql).get(domain);

    if (!result) return null;

    return parseOrganizationRow(result);
  }

  async create(name: string, domain: string, token: string): Promise<number> {
    const sql = `INSERT INTO organizations (name, root_domain, verification_token) VALUES ($1, $2, $3) RETURNING id`;
    const result = (await this.db.prepare(sql).get(name, domain, token)) as { id: number };
    return result.id;
  }

  async createToken(domain: string): Promise<string> {
    const existing = await this.findByDomain(domain);

    if (existing) {
      // Si ya existe, le asignamos/actualizamos el token si no tenía
      const uniqueToken = existing.verification_token || `radar-challenge-${crypto.randomUUID()}`;

      const updateSql = `
      UPDATE organizations
      SET verification_token = $1
      WHERE root_domain = $2
    `;
      await this.db.prepare(updateSql).run(uniqueToken, domain);
      return uniqueToken;
    }

    // Si no existe, la creamos normalmente
    const uniqueToken = `radar-challenge-${crypto.randomUUID()}`;
    await this.create(domain, domain, uniqueToken);
    return uniqueToken;
  }

  async findOrganizationForTenant(tenantId: number): Promise<number | null> {
    const row = await this.db
      .prepare(
        "SELECT organization_id FROM tenant_organizations WHERE tenant_id = $1 ORDER BY organization_id ASC LIMIT 1",
      )
      .get<{ organization_id: number }>(tenantId);
    return row?.organization_id ?? null;
  }

  async findOrCreate(domain: string): Promise<number> {
    const existing = await this.findByDomain(domain);
    if (existing) {
      return existing.id;
    }
    return this.createUnverifiedOrg(domain);
  }

  async findUserOrganizationByDomain(
    domain: string,
    userId: number,
    tenantId: number,
  ): Promise<UserOrganizationMembership | undefined> {
    const sql = `
      SELECT
        o.id AS organization_id,
        o.root_domain,
        o.verified,
        to_rel.granted_role
      FROM organizations o
      INNER JOIN tenant_organizations to_rel ON o.id = to_rel.organization_id
      WHERE o.root_domain = $1
        AND to_rel.user_id = $2
        AND to_rel.tenant_id = $3
      LIMIT 1;
    `;

    const row = await this.db.prepare(sql).get(domain, userId, tenantId);
    if (!row) return undefined;

    return parseUserOrganizationByDomain(row);
  }

  // 1. Vincular un Tenant como dueño/miembro de una Organización
  // 1. Vincular un Tenant como dueño/miembro de una Organización
  async claimOwnership(domain: string, tenantId: number, userId: number): Promise<boolean> {
    return this.db.transaction(async (): Promise<boolean> => {
      const organization = await this.db
        .prepare("SELECT id FROM organizations WHERE root_domain = $1 FOR UPDATE")
        .get<{ id: number }>(domain);
      if (!organization) return false;

      const currentOwner = await this.db
        .prepare(
          "SELECT tenant_id, user_id FROM tenant_organizations WHERE organization_id = $1 AND granted_role = 'internal_owner' LIMIT 1",
        )
        .get<{ tenant_id: number; user_id: number }>(organization.id);

      if (currentOwner) {
        return currentOwner.tenant_id === tenantId && currentOwner.user_id === userId;
      }

      await this.db
        .prepare("UPDATE organizations SET verified = 1 WHERE id = $1")
        .run(organization.id);

      await this.db
        .prepare(
          `INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role)
           VALUES ($1, $2, $3, 'internal_owner')
           ON CONFLICT (tenant_id, organization_id, user_id)
           DO UPDATE SET granted_role = 'internal_owner'`,
        )
        .run(tenantId, organization.id, userId);

      return true;
    });
  }

  // 2. Marcar la organización como verificada
  async markAsVerified(organizationId: number): Promise<void> {
    const sql = `UPDATE organizations SET verified = 1 WHERE id = $1`;
    await this.db.prepare(sql).run(organizationId);
  }

  // 3. Verificar si un Tenant tiene acceso a una Organización (Autorización)
  // sin usar ----
  async isTenantOwner(tenantId: number, organizationId: number): Promise<boolean> {
    const sql = `
      SELECT 1 FROM tenant_organizations
      WHERE tenant_id = $1 AND organization_id = $2
    `;
    const result = await this.db.query(sql).get(tenantId, organizationId);
    return !!result;
  }

  async updateMemberRole(
    tenantId: number,
    organizationId: number,
    userId: number,
    role: GrantedRole,
  ): Promise<boolean> {
    return this.db.transaction(async (): Promise<boolean> => {
      await this.db
        .prepare("SELECT id FROM organizations WHERE id = $1 FOR UPDATE")
        .get(organizationId);

      if (role === "internal_owner") {
        const existingOwner = await this.db
          .prepare(
            `SELECT user_id FROM tenant_organizations
             WHERE organization_id = $1 AND granted_role = 'internal_owner'
               AND NOT (tenant_id = $2 AND user_id = $3)
             LIMIT 1`,
          )
          .get<{ user_id: number }>(organizationId, tenantId, userId);
        if (existingOwner) return false;
      }

      const sql = `
        UPDATE tenant_organizations
        SET granted_role = $1
        WHERE tenant_id = $2 AND organization_id = $3 AND user_id = $4
      `;
      const result = await this.db.prepare(sql).run(role, tenantId, organizationId, userId);
      return result.changes > 0;
    });
  }
  async addMember(
    tenantId: number,
    organizationId: number,
    userId: number,
    role: GrantedRole,
    invitedByUserId: number,
  ): Promise<boolean> {
    const sql = `
      INSERT INTO tenant_organizations (
        tenant_id,
        organization_id,
        user_id,
        granted_role,
        invited_by
      )
      SELECT $1, $2, users.id, $4, $5
      FROM users
      WHERE users.id = $3 AND users.tenant_id = $1
    `;
    const result = await this.db
      .prepare(sql)
      .run(tenantId, organizationId, userId, role, invitedByUserId);
    return result.changes > 0;
  }

  async getAuthorizationState(
    userId: number,
    tenantId: number,
  ): Promise<{ userStatus: UserStatus; memberships: OrganizationMemberRole[] } | null> {
    const rows = await this.db
      .prepare(
        `SELECT
          u.status AS "userStatus",
          to_rel.granted_role AS "grantedRole",
          o.root_domain AS "orgDomain",
          to_rel.organization_id AS "organizationId"
        FROM users u
        LEFT JOIN tenant_organizations to_rel
          ON to_rel.user_id = u.id AND to_rel.tenant_id = u.tenant_id
        LEFT JOIN organizations o ON o.id = to_rel.organization_id
        WHERE u.id = $1 AND u.tenant_id = $2`,
      )
      .all<{
        userStatus: string;
        grantedRole: string | null;
        orgDomain: string | null;
        organizationId: number | null;
      }>(userId, tenantId);

    const user = rows[0];
    if (!user) return null;

    if (
      user.userStatus !== "active" &&
      user.userStatus !== "unverified" &&
      user.userStatus !== "suspended"
    ) {
      throw new Error("[REPOSITORY ERROR] Estado de usuario inválido en autorización");
    }

    const memberships: OrganizationMemberRole[] = [];
    for (const row of rows) {
      if (row.grantedRole === null || row.orgDomain === null || row.organizationId === null) {
        continue;
      }

      memberships.push(
        parseOrganizationMemberRole({
          grantedRole: row.grantedRole,
          orgDomain: row.orgDomain,
          organizationId: row.organizationId,
        }),
      );
    }

    return {
      userStatus: user.userStatus,
      memberships,
    };
  }

  async getMemberRole(
    userId: number,
    organizationId: number,
    tenantId: number,
  ): Promise<OrganizationMemberRole | null> {
    const sql = `
      SELECT
        to_rel.granted_role AS "grantedRole",
        o.root_domain AS "orgDomain",
        to_rel.organization_id AS "organizationId"
      FROM tenant_organizations to_rel
      JOIN organizations o ON o.id = to_rel.organization_id
      WHERE to_rel.user_id = $1
        AND to_rel.organization_id = $2
        AND to_rel.tenant_id = $3
      LIMIT 1;
    `;

    const row = await this.db.prepare(sql).get(userId, organizationId, tenantId);
    if (!row) return null;

    return parseOrganizationMemberRole(row);
  }
  async getAllMembersByOrgId(organizationId: number, tenantId: number): Promise<MemberDTO[]> {
    const sql = `
      SELECT
        u.id AS "userId",
        u.email,
        to_rel.granted_role AS "grantedRole",
        to_rel.created_at AS "joinedAt",
        inviter.email AS "invitedByEmail"
      FROM tenant_organizations to_rel
      JOIN users u ON to_rel.user_id = u.id
      LEFT JOIN users inviter ON to_rel.invited_by = inviter.id
      WHERE to_rel.organization_id = $1 AND to_rel.tenant_id = $2
    `;

    const rows = await this.db.prepare(sql).all<MemberDTO>(organizationId, tenantId);
    return rows;
  }

  async createUnverifiedOrg(domain: string): Promise<number> {
    const insertSql = `
      INSERT INTO organizations (name, root_domain, verified)
      VALUES ($1, $2, 0)
      RETURNING id
    `;
    const result = (await this.db.prepare(insertSql).get(domain, domain)) as { id: number };
    return result.id;
  }

  async getCveInventorySummary(
    organizationId: number,
    tenantId: number,
  ): Promise<CveInventorySummary> {
    const summaryRow = await this.db
      .prepare(
        `
      WITH latest_targets AS (
        SELECT DISTINCT ON (LOWER(BTRIM(t.host))) t.id, t.host, t.webserver
        FROM targets t
        INNER JOIN scans s ON s.id = t.scan_id
        WHERE s.organization_id = $1 AND s.tenant_id = $2 AND s.status = 'completed'
        ORDER BY LOWER(BTRIM(t.host)), s.created_at DESC, s.id DESC, t.id DESC
      ),
      current_findings AS (
        SELECT DISTINCT v.cve_id, v.severity, lt.id AS target_id, lt.host, lt.webserver
        FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
      ),
      cve_severity AS (
        SELECT cve_id, (ARRAY_AGG(severity ORDER BY CASE severity
          WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3
          WHEN 'LOW' THEN 4 ELSE 5 END))[1] AS severity
        FROM current_findings
        GROUP BY cve_id
      )
      SELECT
        COUNT(*)::int AS "totalUniqueCves",
        COUNT(*) FILTER (WHERE severity = 'CRITICAL')::int AS critical,
        COUNT(*) FILTER (WHERE severity = 'HIGH')::int AS high,
        COUNT(*) FILTER (WHERE severity = 'MEDIUM')::int AS medium,
        COUNT(*) FILTER (WHERE severity = 'LOW')::int AS low,
        COUNT(*) FILTER (WHERE severity = 'UNKNOWN')::int AS unknown
      FROM cve_severity
    `,
      )
      .get<{
        totalUniqueCves: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
        unknown: number;
      }>(organizationId, tenantId);

    const technologyRows = await this.db
      .prepare(
        `
      WITH latest_targets AS (
        SELECT DISTINCT ON (LOWER(BTRIM(t.host))) t.id, t.host, t.webserver
        FROM targets t
        INNER JOIN scans s ON s.id = t.scan_id
        WHERE s.organization_id = $1 AND s.tenant_id = $2 AND s.status = 'completed'
        ORDER BY LOWER(BTRIM(t.host)), s.created_at DESC, s.id DESC, t.id DESC
      ),
      current_findings AS (
        SELECT DISTINCT v.cve_id, lt.id AS target_id, lt.host, lt.webserver
        FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
      ),
      target_technologies AS (
        SELECT cf.cve_id, cf.host, technologies.technology
        FROM current_findings cf
        CROSS JOIN LATERAL (
          SELECT NULLIF(BTRIM(cf.webserver), '') AS technology
          UNION
          SELECT NULLIF(BTRIM(CONCAT_WS('/', hs.name, hs.version)), '')
          FROM http_stack hs WHERE hs.target_id = cf.target_id
        ) technologies
        WHERE technologies.technology IS NOT NULL
      )
      SELECT technology, COUNT(DISTINCT cve_id)::int AS "cveCount",
        COUNT(DISTINCT host)::int AS "affectedSubdomainsCount"
      FROM target_technologies
      GROUP BY technology
      ORDER BY "affectedSubdomainsCount" DESC, "cveCount" DESC, technology ASC
      LIMIT 8
    `,
      )
      .all<{
        technology: string;
        cveCount: number;
        affectedSubdomainsCount: number;
      }>(organizationId, tenantId);

    return {
      totalUniqueCves: summaryRow?.totalUniqueCves ?? 0,
      bySeverity: {
        CRITICAL: summaryRow?.critical ?? 0,
        HIGH: summaryRow?.high ?? 0,
        MEDIUM: summaryRow?.medium ?? 0,
        LOW: summaryRow?.low ?? 0,
        UNKNOWN: summaryRow?.unknown ?? 0,
      },
      topTechnologies: technologyRows,
    };
  }

  async getCveInventoryItems(
    query: CveInventoryQuery,
  ): Promise<{ items: CveInventoryItem[]; totalItems: number }> {
    const { organizationId, tenantId, page, pageSize, search, severity, technology } = query;
    const filters: string[] = [];
    const parameters: unknown[] = [organizationId, tenantId];
    const addParameter = (value: unknown): string => {
      parameters.push(value);
      return "$" + parameters.length;
    };

    const severityParameter = severity ? addParameter(severity) : null;
    const severityHavingSql = severityParameter
      ? " HAVING (ARRAY_AGG(v.severity ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END))[1] = " +
        severityParameter
      : "";
    if (search) {
      const searchParameter = addParameter("%" + search.toLowerCase() + "%");
      filters.push(
        "(LOWER(v.cve_id) LIKE " +
          searchParameter +
          " OR LOWER(COALESCE(v.description, '')) LIKE " +
          searchParameter +
          " OR LOWER(lt.host) LIKE " +
          searchParameter +
          " OR LOWER(COALESCE(lt.webserver, '')) LIKE " +
          searchParameter +
          ")",
      );
    }
    if (technology) {
      const technologyParameter = addParameter("%" + technology.toLowerCase() + "%");
      filters.push(
        "(LOWER(COALESCE(lt.webserver, '')) LIKE " +
          technologyParameter +
          " OR EXISTS (SELECT 1 FROM http_stack filter_stack WHERE filter_stack.target_id = lt.id AND LOWER(CONCAT_WS('/', filter_stack.name, filter_stack.version)) LIKE " +
          technologyParameter +
          "))",
      );
    }
    const filterSql = filters.length > 0 ? " AND " + filters.join(" AND ") : "";

    const countRow = await this.db
      .prepare(
        `
      WITH latest_targets AS (
        SELECT DISTINCT ON (LOWER(BTRIM(t.host))) t.id, t.host, t.webserver
        FROM targets t INNER JOIN scans s ON s.id = t.scan_id
        WHERE s.organization_id = $1 AND s.tenant_id = $2 AND s.status = 'completed'
        ORDER BY LOWER(BTRIM(t.host)), s.created_at DESC, s.id DESC, t.id DESC
      )
      SELECT COUNT(*)::int AS total
      FROM (
        SELECT v.cve_id
        FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
        WHERE TRUE ${filterSql}
        GROUP BY v.cve_id
        ${severityHavingSql}
      ) filtered_cves
    `,
      )
      .get<{ total: number }>(...parameters);

    const totalItems = countRow?.total ?? 0;
    const dataParameters = [...parameters, pageSize, (page - 1) * pageSize];
    const limitParameter = "$" + (dataParameters.length - 1);
    const offsetParameter = "$" + dataParameters.length;
    const rows = await this.db
      .prepare(
        `
      WITH latest_targets AS (
        SELECT DISTINCT ON (LOWER(BTRIM(t.host)))
          t.id, t.scan_id, t.host, t.ip, t.status_code, t.webserver,
          t.analysis_confidence, t.hsts, t.csp, t.xfo, t.nosniff, s.created_at AS scan_created_at
        FROM targets t INNER JOIN scans s ON s.id = t.scan_id
        WHERE s.organization_id = $1 AND s.tenant_id = $2 AND s.status = 'completed'
        ORDER BY LOWER(BTRIM(t.host)), s.created_at DESC, s.id DESC, t.id DESC
      ),
      grouped_cves AS (
        SELECT v.cve_id,
          (ARRAY_AGG(v.severity ORDER BY CASE v.severity
            WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3
            WHEN 'LOW' THEN 4 ELSE 5 END))[1] AS severity,
          MAX(v.score)::float AS score, MAX(v.description) AS description,
          COUNT(DISTINCT lt.host)::int AS "affectedSubdomainsCount"
        FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
        WHERE TRUE ${filterSql}
        GROUP BY v.cve_id
        ${severityHavingSql}
      )
      SELECT gc.*,
        (
          SELECT MIN(v_history.created_at)::text
          FROM vulnerabilities v_history
          INNER JOIN targets t_history ON t_history.id = v_history.target_id
          INNER JOIN scans s_history ON s_history.id = t_history.scan_id
          WHERE v_history.cve_id = gc.cve_id
            AND s_history.organization_id = $1
            AND s_history.tenant_id = $2
        ) AS "firstSeenAt",
        (
          SELECT MAX(v_history.created_at)::text
          FROM vulnerabilities v_history
          INNER JOIN targets t_history ON t_history.id = v_history.target_id
          INNER JOIN scans s_history ON s_history.id = t_history.scan_id
          WHERE v_history.cve_id = gc.cve_id
            AND s_history.organization_id = $1
            AND s_history.tenant_id = $2
        ) AS "lastSeenAt",
        ARRAY(
          SELECT DISTINCT lt.host FROM latest_targets lt
          INNER JOIN vulnerabilities v ON v.target_id = lt.id
          WHERE v.cve_id = gc.cve_id ORDER BY lt.host LIMIT 3
        ) AS "sampleHosts",
        ARRAY(
          SELECT DISTINCT technology FROM (
            SELECT NULLIF(BTRIM(lt.webserver), '') AS technology
            FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
            WHERE v.cve_id = gc.cve_id
            UNION
            SELECT NULLIF(BTRIM(CONCAT_WS('/', hs.name, hs.version)), '') AS technology
            FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
            INNER JOIN http_stack hs ON hs.target_id = lt.id
            WHERE v.cve_id = gc.cve_id
          ) technologies WHERE technology IS NOT NULL ORDER BY technology
        ) AS "detectedTechnologies",
        (
          SELECT json_agg(json_build_object(
            'targetId', lt.id, 'scanId', lt.scan_id, 'host', lt.host, 'ip', lt.ip,
            'statusCode', lt.status_code, 'webserver', lt.webserver,
            'analysisConfidence', COALESCE(lt.analysis_confidence, 'low'),
            'ports', COALESCE((
              SELECT json_agg(json_build_object('port', p.port, 'service', p.service, 'version', p.version) ORDER BY p.port)
              FROM ports p WHERE p.target_id = lt.id
            ), '[]'::json),
            'securityGaps', array_remove(ARRAY[
              CASE WHEN lt.hsts = 0 THEN 'HSTS' END,
              CASE WHEN lt.csp = 0 THEN 'CSP' END,
              CASE WHEN lt.xfo = 0 THEN 'XFO' END,
              CASE WHEN lt.nosniff = 0 THEN 'NOSNIFF' END
            ], NULL),
            'detectedAt', lt.scan_created_at::text
          ) ORDER BY lt.host)
          FROM latest_targets lt INNER JOIN vulnerabilities v ON v.target_id = lt.id
          WHERE v.cve_id = gc.cve_id
        ) AS "affectedTargets"
      FROM grouped_cves gc
      ORDER BY CASE gc.severity
        WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END,
        gc.score DESC NULLS LAST, gc.cve_id ASC
      LIMIT ${limitParameter} OFFSET ${offsetParameter}
    `,
      )
      .all<{
        cve_id: string;
        severity: CveSeverity;
        score: number | null;
        description: string | null;
        affectedSubdomainsCount: number;
        firstSeenAt: string | null;
        lastSeenAt: string | null;
        sampleHosts: string[];
        detectedTechnologies: string[];
        affectedTargets: InventoryAffectedTarget[];
      }>(...dataParameters);

    const items: CveInventoryItem[] = rows.map((row) => ({
      cveId: row.cve_id,
      severity: row.severity,
      score: row.score,
      description: row.description,
      affectedSubdomainsCount: row.affectedSubdomainsCount,
      sampleHosts: row.sampleHosts,
      detectedTechnologies: row.detectedTechnologies,
      firstSeenAt: row.firstSeenAt,
      lastSeenAt: row.lastSeenAt,
      affectedTargets: row.affectedTargets.map((target) => ({
        ...target,
        ports: target.ports,
        securityGaps: target.securityGaps,
      })),
    }));

    return { items, totalItems };
  }
  async getActionableFindings(query: ActionableFindingsPageQuery): Promise<{
    scanId: number | null;
    summary: {
      exposedSubdomainsTotal: number;
      exposedServicesTotal: number;
      uniqueCvesTotal: number;
      totalIps: number;
      relevantChangesTotal: number;
    };
    exposedPorts: Array<{
      port: number;
      protocol: number | null;
      service: string | null;
      affectedSubdomains: number;
    }>;
    exposedPortsTotal: number;
    cves: Array<{
      cveId: string;
      severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
      score: number | null;
      affectedSubdomains: number;
    }>;
    ipDistribution: Array<{
      ip: string;
      subdomainsTotal: number;
      subdomainsWithFindings: number;
      delta: { added: number; removed: number };
    }>;
    ipDistributionTotal: number;
    changes: Array<{
      hostname: string;
      subdomainId: number | null;
      changeType: 1 | 2 | 3;
      field: string | null;
      previousValue: string | null;
      newValue: string | null;
    }>;
    changesTotal: number;
  }> {
    const { organizationId, tenantId } = query;
    const latestScan = await this.db
      .prepare(
        `
          SELECT id
          FROM scans
          WHERE organization_id = $1
            AND tenant_id = $2
            AND status = 'completed'
          ORDER BY created_at DESC, id DESC
          LIMIT 1
        `,
      )
      .get<{ id: number }>(organizationId, tenantId);

    if (!latestScan) {
      return {
        scanId: null,
        summary: {
          exposedSubdomainsTotal: 0,
          exposedServicesTotal: 0,
          uniqueCvesTotal: 0,
          totalIps: 0,
          relevantChangesTotal: 0,
        },
        exposedPorts: [],
        exposedPortsTotal: 0,
        cves: [],
        ipDistribution: [],
        ipDistributionTotal: 0,
        changes: [],
        changesTotal: 0,
      };
    }

    const previousScan = await this.db
      .prepare(
        `
          SELECT id
          FROM scans
          WHERE organization_id = $1
            AND tenant_id = $2
            AND status = 'completed'
            AND id <> $3
          ORDER BY created_at DESC, id DESC
          LIMIT 1
        `,
      )
      .get<{ id: number }>(organizationId, tenantId, latestScan.id);

    const scanId = latestScan.id;
    const previousScanId = previousScan?.id ?? null;
    const actionablePorts = [...ACTIONABLE_EXPOSURE_PORTS];
    const portsOffset = (query.portsPage - 1) * query.pageSize;
    const ipsOffset = (query.ipsPage - 1) * query.pageSize;
    const changesOffset = (query.changesPage - 1) * query.pageSize;

    const [
      summaryRow,
      exposedPortsCountRow,
      exposedPortRows,
      cveRows,
      ipDistributionCountRow,
      ipDistributionRows,
      changesCountRow,
      changeRows,
    ] = await Promise.all([
      this.db
        .prepare(
          `
            WITH current_targets AS (
              SELECT t.id, t.host, t.ip, t.priority
              FROM targets t
              INNER JOIN scans s ON s.id = t.scan_id
              WHERE t.scan_id = $1
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND s.status = 'completed'
            ),
            relevant_services AS (
              SELECT p.port, p.protocol, p.service
              FROM ports p
              INNER JOIN current_targets t ON t.id = p.target_id
              WHERE p.port = ANY($4::int[])
              GROUP BY p.port, p.protocol, p.service
            ),
            relevant_changes AS (
              SELECT sc.id
              FROM scan_changes sc
              INNER JOIN scans s ON s.id = sc.scan_id
              WHERE sc.scan_id = $1
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND sc.change_type <> 1
                AND (
                  (
                    sc.change_type = 2
                    AND EXISTS (
                      SELECT 1 FROM targets removed_target
                      WHERE removed_target.scan_id = $5
                        AND LOWER(BTRIM(removed_target.host)) = LOWER(BTRIM(sc.host))
                        AND removed_target.priority >= 2
                    )
                  )
                  OR (
                    sc.field_changed IN ('ip', 'asn', 'asn_owner', 'asname', 'webserver', 'http_stack')
                    OR (
                      sc.field_changed = 'ports'
                      AND (
                        EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.old_value, '')::jsonb, '[]'::jsonb)) AS old_port(value)
                          WHERE (old_port.value->>'port')::int = ANY($4::int[])
                        )
                        OR EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.new_value, '')::jsonb, '[]'::jsonb)) AS new_port(value)
                          WHERE (new_port.value->>'port')::int = ANY($4::int[])
                        )
                      )
                    )
                    OR (
                      sc.field_changed = 'vulnerabilities'
                      AND (
                        EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.old_value, '')::jsonb, '[]'::jsonb)) AS old_vulnerability(value)
                          WHERE UPPER(old_vulnerability.value->>'severity') IN ('CRITICAL', 'HIGH')
                        )
                        OR EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.new_value, '')::jsonb, '[]'::jsonb)) AS new_vulnerability(value)
                          WHERE UPPER(new_vulnerability.value->>'severity') IN ('CRITICAL', 'HIGH')
                        )
                      )
                    )
                  )
                )
            )
            SELECT
              (SELECT COUNT(*)::int FROM current_targets WHERE priority >= 2) AS "exposedSubdomainsTotal",
              (SELECT COUNT(*)::int FROM relevant_services) AS "exposedServicesTotal",
              (SELECT COUNT(DISTINCT UPPER(BTRIM(v.cve_id)))::int
                FROM vulnerabilities v
                INNER JOIN current_targets t ON t.id = v.target_id) AS "uniqueCvesTotal",
              (SELECT COUNT(DISTINCT ip)::int FROM current_targets WHERE ip IS NOT NULL AND BTRIM(ip) <> '') AS "totalIps",
              (SELECT COUNT(*)::int FROM relevant_changes) AS "relevantChangesTotal"
          `,
        )
        .get<{
          exposedSubdomainsTotal: number;
          exposedServicesTotal: number;
          uniqueCvesTotal: number;
          totalIps: number;
          relevantChangesTotal: number;
        }>(scanId, organizationId, tenantId, actionablePorts, previousScanId),
      this.db
        .prepare(
          `
            SELECT COUNT(*)::int AS total
            FROM (
              SELECT p.port, p.protocol, p.service
              FROM ports p
              INNER JOIN targets t ON t.id = p.target_id
              INNER JOIN scans s ON s.id = t.scan_id
              WHERE t.scan_id = $1
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND s.status = 'completed'
                AND p.port = ANY($4::int[])
              GROUP BY p.port, p.protocol, p.service
            ) service_groups
          `,
        )
        .get<{ total: number }>(scanId, organizationId, tenantId, actionablePorts),
      this.db
        .prepare(
          `
            SELECT
              p.port,
              p.protocol,
              p.service,
              COUNT(DISTINCT t.id)::int AS "affectedSubdomains"
            FROM ports p
            INNER JOIN targets t ON t.id = p.target_id
            INNER JOIN scans s ON s.id = t.scan_id
            WHERE t.scan_id = $1
              AND s.organization_id = $2
              AND s.tenant_id = $3
              AND s.status = 'completed'
              AND p.port = ANY($4::int[])
            GROUP BY p.port, p.protocol, p.service
            ORDER BY "affectedSubdomains" DESC, p.port ASC, p.service ASC
            LIMIT $5 OFFSET $6
          `,
        )
        .all<{
          port: number;
          protocol: number | null;
          service: string | null;
          affectedSubdomains: number;
        }>(scanId, organizationId, tenantId, actionablePorts, query.pageSize, portsOffset),
      this.db
        .prepare(
          `
            SELECT
              UPPER(BTRIM(v.cve_id)) AS "cveId",
              (ARRAY_AGG(v.severity ORDER BY CASE v.severity
                WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4 ELSE 5 END))[1] AS severity,
              MAX(v.score)::float AS score,
              COUNT(DISTINCT t.id)::int AS "affectedSubdomains"
            FROM vulnerabilities v
            INNER JOIN targets t ON t.id = v.target_id
            INNER JOIN scans s ON s.id = t.scan_id
            WHERE t.scan_id = $1
              AND s.organization_id = $2
              AND s.tenant_id = $3
              AND s.status = 'completed'
            GROUP BY UPPER(BTRIM(v.cve_id))
            ORDER BY CASE (ARRAY_AGG(v.severity ORDER BY CASE v.severity
              WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3
              WHEN 'LOW' THEN 4 ELSE 5 END))[1]
                WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4 ELSE 5 END,
              MAX(v.score) DESC NULLS LAST,
              UPPER(BTRIM(v.cve_id)) ASC
            LIMIT 3
          `,
        )
        .all<{
          cveId: string;
          severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
          score: number | null;
          affectedSubdomains: number;
        }>(scanId, organizationId, tenantId),
      this.db
        .prepare(
          `
            WITH current_targets AS (
              SELECT t.id, t.host, t.ip
              FROM targets t
              INNER JOIN scans s ON s.id = t.scan_id
              WHERE t.scan_id = $1
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND s.status = 'completed'
                AND t.ip IS NOT NULL
                AND BTRIM(t.ip) <> ''
            ),
            previous_targets AS (
              SELECT t.id, t.host, t.ip
              FROM targets t
              INNER JOIN scans s ON s.id = t.scan_id
              WHERE t.scan_id = $4
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND s.status = 'completed'
                AND t.ip IS NOT NULL
                AND BTRIM(t.ip) <> ''
            ),
            ip_set AS (
              SELECT ip FROM current_targets
              UNION
              SELECT ip FROM previous_targets
            )
            SELECT COUNT(*)::int AS total FROM ip_set
          `,
        )
        .get<{ total: number }>(scanId, organizationId, tenantId, previousScanId),
      this.db
        .prepare(
          `
            WITH current_targets AS (
              SELECT t.id, t.host, t.ip, t.priority
              FROM targets t
              INNER JOIN scans s ON s.id = t.scan_id
              WHERE t.scan_id = $1
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND s.status = 'completed'
                AND t.ip IS NOT NULL
                AND BTRIM(t.ip) <> ''
            ),
            previous_targets AS (
              SELECT t.id, t.host, t.ip, t.priority
              FROM targets t
              INNER JOIN scans s ON s.id = t.scan_id
              WHERE t.scan_id = $4
                AND s.organization_id = $2
                AND s.tenant_id = $3
                AND s.status = 'completed'
                AND t.ip IS NOT NULL
                AND BTRIM(t.ip) <> ''
            ),
            ip_set AS (
              SELECT ip FROM current_targets
              UNION
              SELECT ip FROM previous_targets
            ),
            current_counts AS (
              SELECT ip,
                COUNT(DISTINCT host)::int AS "subdomainsTotal",
                COUNT(DISTINCT host) FILTER (WHERE priority >= 2)::int AS "subdomainsWithFindings"
              FROM current_targets
              GROUP BY ip
            ),
            added_counts AS (
              SELECT current_target.ip, COUNT(DISTINCT current_target.host)::int AS added
              FROM current_targets current_target
              LEFT JOIN previous_targets previous
                ON LOWER(BTRIM(previous.host)) = LOWER(BTRIM(current_target.host))
                AND previous.ip = current_target.ip
              WHERE previous.id IS NULL
              GROUP BY current_target.ip
            ),
            removed_counts AS (
              SELECT previous.ip, COUNT(DISTINCT previous.host)::int AS removed
              FROM previous_targets previous
              LEFT JOIN current_targets current_target
                ON LOWER(BTRIM(current_target.host)) = LOWER(BTRIM(previous.host))
                AND current_target.ip = previous.ip
              WHERE current_target.id IS NULL
              GROUP BY previous.ip
            )
            SELECT
              ip_set.ip,
              COALESCE(current_counts."subdomainsTotal", 0)::int AS "subdomainsTotal",
              COALESCE(current_counts."subdomainsWithFindings", 0)::int AS "subdomainsWithFindings",
              COALESCE(added_counts.added, 0)::int AS added,
              COALESCE(removed_counts.removed, 0)::int AS removed
            FROM ip_set
            LEFT JOIN current_counts ON current_counts.ip = ip_set.ip
            LEFT JOIN added_counts ON added_counts.ip = ip_set.ip
            LEFT JOIN removed_counts ON removed_counts.ip = ip_set.ip
            ORDER BY "subdomainsWithFindings" DESC, "subdomainsTotal" DESC, ip_set.ip ASC
            LIMIT $5 OFFSET $6
          `,
        )
        .all<{
          ip: string;
          subdomainsTotal: number;
          subdomainsWithFindings: number;
          added: number;
          removed: number;
        }>(scanId, organizationId, tenantId, previousScanId, query.pageSize, ipsOffset),
      this.db
        .prepare(
          `
            SELECT COUNT(*)::int AS total
            FROM scan_changes sc
            INNER JOIN scans s ON s.id = sc.scan_id
            WHERE sc.scan_id = $1
              AND s.organization_id = $2
              AND s.tenant_id = $3
              AND s.status = 'completed'
              AND sc.change_type <> 1
              AND (
                (
                  sc.change_type = 2
                  AND EXISTS (
                    SELECT 1 FROM targets removed_target
                    WHERE removed_target.scan_id = $4
                      AND LOWER(BTRIM(removed_target.host)) = LOWER(BTRIM(sc.host))
                      AND removed_target.priority >= 2
                  )
                )
                OR (
                    sc.field_changed IN ('ip', 'asn', 'asn_owner', 'asname', 'webserver', 'http_stack')
                    OR (
                      sc.field_changed = 'ports'
                      AND (
                        EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.old_value, '')::jsonb, '[]'::jsonb)) AS old_port(value)
                          WHERE (old_port.value->>'port')::int = ANY($5::int[])
                        )
                        OR EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.new_value, '')::jsonb, '[]'::jsonb)) AS new_port(value)
                          WHERE (new_port.value->>'port')::int = ANY($5::int[])
                        )
                      )
                    )
                    OR (
                      sc.field_changed = 'vulnerabilities'
                      AND (
                        EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.old_value, '')::jsonb, '[]'::jsonb)) AS old_vulnerability(value)
                          WHERE UPPER(old_vulnerability.value->>'severity') IN ('CRITICAL', 'HIGH')
                        )
                        OR EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.new_value, '')::jsonb, '[]'::jsonb)) AS new_vulnerability(value)
                          WHERE UPPER(new_vulnerability.value->>'severity') IN ('CRITICAL', 'HIGH')
                        )
                      )
                    )
                  )
              )
          `,
        )
        .get<{ total: number }>(scanId, organizationId, tenantId, previousScanId, actionablePorts),
      this.db
        .prepare(
          `
            SELECT
              sc.host AS hostname,
              current_target.id AS "subdomainId",
              sc.change_type AS "changeType",
              sc.field_changed AS field,
              sc.old_value AS "previousValue",
              sc.new_value AS "newValue"
            FROM scan_changes sc
            INNER JOIN scans s ON s.id = sc.scan_id
            LEFT JOIN targets current_target
              ON current_target.scan_id = sc.scan_id
              AND LOWER(BTRIM(current_target.host)) = LOWER(BTRIM(sc.host))
            WHERE sc.scan_id = $1
              AND s.organization_id = $2
              AND s.tenant_id = $3
              AND s.status = 'completed'
              AND sc.change_type <> 1
              AND (
                (
                  sc.change_type = 2
                  AND EXISTS (
                    SELECT 1 FROM targets removed_target
                    WHERE removed_target.scan_id = $4
                      AND LOWER(BTRIM(removed_target.host)) = LOWER(BTRIM(sc.host))
                      AND removed_target.priority >= 2
                  )
                )
                OR (
                    sc.field_changed IN ('ip', 'asn', 'asn_owner', 'asname', 'webserver', 'http_stack')
                    OR (
                      sc.field_changed = 'ports'
                      AND (
                        EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.old_value, '')::jsonb, '[]'::jsonb)) AS old_port(value)
                          WHERE (old_port.value->>'port')::int = ANY($5::int[])
                        )
                        OR EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.new_value, '')::jsonb, '[]'::jsonb)) AS new_port(value)
                          WHERE (new_port.value->>'port')::int = ANY($5::int[])
                        )
                      )
                    )
                    OR (
                      sc.field_changed = 'vulnerabilities'
                      AND (
                        EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.old_value, '')::jsonb, '[]'::jsonb)) AS old_vulnerability(value)
                          WHERE UPPER(old_vulnerability.value->>'severity') IN ('CRITICAL', 'HIGH')
                        )
                        OR EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(COALESCE(NULLIF(sc.new_value, '')::jsonb, '[]'::jsonb)) AS new_vulnerability(value)
                          WHERE UPPER(new_vulnerability.value->>'severity') IN ('CRITICAL', 'HIGH')
                        )
                      )
                    )
                  )
              )
            ORDER BY
              CASE WHEN sc.change_type = 3 THEN 1 ELSE 2 END,
              sc.id DESC
            LIMIT $6 OFFSET $7
          `,
        )
        .all<{
          hostname: string;
          subdomainId: number | null;
          changeType: number;
          field: string | null;
          previousValue: string | null;
          newValue: string | null;
        }>(
          scanId,
          organizationId,
          tenantId,
          previousScanId,
          actionablePorts,
          query.pageSize,
          changesOffset,
        ),
    ]);

    const exposedSubdomainsTotal = summaryRow?.exposedSubdomainsTotal ?? 0;
    const exposedPortsTotal = exposedPortsCountRow?.total ?? 0;
    const ipDistributionTotal = ipDistributionCountRow?.total ?? 0;
    const changesTotal = changesCountRow?.total ?? 0;

    return {
      scanId,
      summary: {
        exposedSubdomainsTotal,
        exposedServicesTotal: summaryRow?.exposedServicesTotal ?? 0,
        uniqueCvesTotal: summaryRow?.uniqueCvesTotal ?? 0,
        totalIps: summaryRow?.totalIps ?? 0,
        relevantChangesTotal: summaryRow?.relevantChangesTotal ?? 0,
      },
      exposedPorts: exposedPortRows,
      exposedPortsTotal,
      cves: cveRows,
      ipDistribution: ipDistributionRows.map((row) => ({
        ip: row.ip,
        subdomainsTotal: row.subdomainsTotal,
        subdomainsWithFindings: row.subdomainsWithFindings,
        delta: { added: row.added, removed: row.removed },
      })),
      ipDistributionTotal,
      changes: changeRows.map((row) => ({
        ...row,
        changeType:
          row.changeType === 1 || row.changeType === 2 || row.changeType === 3
            ? row.changeType
            : (() => {
                throw new Error("[REPOSITORY ERROR] Invalid actionable change type");
              })(),
        previousValue: filterActionableDeltaValue(row.field, row.previousValue),
        newValue: filterActionableDeltaValue(row.field, row.newValue),
      })),
      changesTotal,
    };
  }

  async getInfrastructureMap(query: {
    organizationId: number;
    tenantId: number;
    country?: string;
    asn?: string;
    server?: string;
    page: number;
    pageSize: number;
  }): Promise<InfrastructureMapRepositoryResult | null> {
    const latestScan = await this.db.prepare(`
      SELECT id
      FROM scans
      WHERE organization_id = $1 AND tenant_id = $2 AND status = 'completed'
      ORDER BY created_at DESC, id DESC
      LIMIT 1
    `).get<{ id: number }>(query.organizationId, query.tenantId);

    if (!latestScan) return null;

    const scanId = latestScan.id;
    const country = query.country ?? null;
    const asn = query.asn ?? null;
    const server = query.server ?? null;
    const offset = (query.page - 1) * query.pageSize;
    const filterSql = `
      AND ($2::text IS NULL OR i.country = $2)
      AND ($3::text IS NULL OR i.asn = $3)
      AND ($4::text IS NULL OR EXISTS (
        SELECT 1 FROM targets sf
        WHERE sf.scan_id = i.scan_id AND sf.ip = i.ip AND sf.webserver = $4
      ))
    `;
    const params = [scanId, country, asn, server];

    const [summary, countryRows, regionRows, asnRows, serverRows, providerRows, ipCount, ipRows] = await Promise.all([
      this.db.prepare(`
        WITH scoped_ips AS (
          SELECT i.* FROM infrastructure i WHERE i.scan_id = $1 ${filterSql}
        ), scoped_targets AS (
          SELECT t.* FROM targets t
          WHERE t.scan_id = $1
            AND ($2::text IS NULL OR EXISTS (SELECT 1 FROM scoped_ips i WHERE i.ip = t.ip))
            AND ($3::text IS NULL OR EXISTS (SELECT 1 FROM scoped_ips i WHERE i.ip = t.ip AND i.asn = $3))
            AND ($4::text IS NULL OR t.webserver = $4)
        )
        SELECT
          (SELECT COUNT(DISTINCT host)::int FROM scoped_targets) AS "totalHosts",
          (SELECT COUNT(DISTINCT ip)::int FROM scoped_targets WHERE ip IS NOT NULL AND BTRIM(ip) <> '') AS "totalIPs",
          (SELECT COUNT(DISTINCT country)::int FROM scoped_ips WHERE country IS NOT NULL) AS "totalCountries",
          (SELECT COUNT(DISTINCT region)::int FROM scoped_ips WHERE region IS NOT NULL) AS "totalRegions",
          (SELECT COUNT(DISTINCT asn)::int FROM scoped_ips WHERE asn IS NOT NULL) AS "totalASNs",
          (SELECT COUNT(DISTINCT org)::int FROM scoped_ips WHERE org IS NOT NULL) AS "totalProviders",
          (SELECT COUNT(DISTINCT webserver)::int FROM scoped_targets WHERE webserver IS NOT NULL) AS "totalServers",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE ip_api_enriched = 1) AS "enrichedIPs",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE iscloud = 0) AS "nonCloudIPs",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE iscloud = 1) AS "cloudIPs",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE hosting = 1) AS "hostingIPs",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE isproxy = 1) AS "proxyIPs",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE iscloud = 0 AND isproxy = 0 AND hosting = 0) AS "directIPs",
          (SELECT COUNT(*)::int FROM scoped_ips WHERE iscloud IS NULL OR isproxy IS NULL OR hosting IS NULL) AS "unknownClassificationIPs"
      `).get<InfrastructureMapResponse["summary"]>( ...params),
      this.db.prepare(`
        WITH scoped_ips AS (SELECT i.* FROM infrastructure i WHERE i.scan_id = $1 ${filterSql})
        SELECT i.country AS country,
          COUNT(DISTINCT i.ip)::int AS "totalIPs",
          COUNT(DISTINCT t.host)::int AS "totalHosts",
          COUNT(DISTINCT i.asn)::int AS "totalASNs",
          COUNT(DISTINCT i.org)::int AS "totalProviders",
          COUNT(DISTINCT t.webserver)::int AS "totalServers",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.iscloud = 1)::int AS "cloudIPs",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.hosting = 1)::int AS "hostingIPs",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.isproxy = 1)::int AS "proxyIPs",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.iscloud = 0 AND i.hosting = 0 AND i.isproxy = 0)::int AS "directIPs",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.iscloud IS NULL OR i.hosting IS NULL OR i.isproxy IS NULL)::int AS "unknownClassificationIPs",
          COUNT(DISTINCT t.host) FILTER (WHERE t.priority >= 2)::int AS "hostsWithFindings"
        FROM scoped_ips i LEFT JOIN targets t ON t.scan_id = i.scan_id AND t.ip = i.ip
        WHERE i.country IS NOT NULL
        GROUP BY i.country ORDER BY "totalIPs" DESC, i.country ASC
      `).all<InfrastructureMapResponse["countries"][number]>(...params),
      this.db.prepare(`
        WITH scoped_ips AS (
          SELECT i.* FROM infrastructure i WHERE i.scan_id = $1 ${filterSql}
        ), region_asns AS (
          SELECT country, region, asn, MAX(asn_owner) AS "asnOwner",
            MAX(asname) AS asname, COUNT(DISTINCT ip)::int AS "totalIPs"
          FROM scoped_ips
          WHERE country IS NOT NULL AND region IS NOT NULL AND asn IS NOT NULL
          GROUP BY country, region, asn
        )
        SELECT i.country AS country, i.region AS region,
          COUNT(DISTINCT i.ip)::int AS "totalIPs",
          COUNT(DISTINCT t.host)::int AS "totalHosts",
          COALESCE(
            JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT(
              'asn', ra.asn,
              'asnOwner', ra."asnOwner",
              'asname', ra.asname,
              'totalIPs', ra."totalIPs"
            )) FILTER (WHERE ra.asn IS NOT NULL),
            '[]'::jsonb
          ) AS asns
        FROM scoped_ips i
        LEFT JOIN targets t ON t.scan_id = i.scan_id AND t.ip = i.ip
        LEFT JOIN region_asns ra ON ra.country = i.country AND ra.region = i.region
        WHERE i.country IS NOT NULL AND i.region IS NOT NULL
        GROUP BY i.country, i.region
        ORDER BY i.country ASC, "totalIPs" DESC, i.region ASC
      `).all<InfrastructureMapResponse["regions"][number]>(...params),
      this.db.prepare(`
        WITH scoped_ips AS (SELECT i.* FROM infrastructure i WHERE i.scan_id = $1 ${filterSql})
        SELECT i.asn AS asn, MAX(i.asn_owner) AS "asnOwner", MAX(i.asname) AS asname,
          COUNT(DISTINCT i.ip)::int AS "totalIPs", COUNT(DISTINCT t.host)::int AS "totalHosts",
          COUNT(DISTINCT i.country)::int AS countries,
          ARRAY_REMOVE(ARRAY_AGG(DISTINCT i.org), NULL) AS providers,
          COUNT(DISTINCT i.ip) FILTER (WHERE i.iscloud = 1)::int AS "cloudIPs",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.hosting = 1)::int AS "hostingIPs",
          COUNT(DISTINCT i.ip) FILTER (WHERE i.isproxy = 1)::int AS "proxyIPs"
        FROM scoped_ips i LEFT JOIN targets t ON t.scan_id = i.scan_id AND t.ip = i.ip
        WHERE i.asn IS NOT NULL GROUP BY i.asn
        ORDER BY "totalIPs" DESC, i.asn ASC LIMIT 100
      `).all<InfrastructureMapResponse["asns"][number]>(...params),
      this.db.prepare(`
        SELECT t.webserver AS fingerprint, COUNT(DISTINCT t.ip)::int AS "totalIPs",
          COUNT(DISTINCT t.host)::int AS "totalHosts", COUNT(DISTINCT i.country)::int AS countries,
          COUNT(DISTINCT i.asn)::int AS asns
        FROM targets t LEFT JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
        WHERE t.scan_id = $1 AND t.webserver IS NOT NULL
          AND ($2::text IS NULL OR i.country = $2)
          AND ($3::text IS NULL OR i.asn = $3)
          AND ($4::text IS NULL OR t.webserver = $4)
        GROUP BY t.webserver ORDER BY "totalIPs" DESC, t.webserver ASC LIMIT 100
      `).all<InfrastructureMapResponse["servers"][number]>(...params),
      this.db.prepare(`
        WITH scoped_ips AS (SELECT i.* FROM infrastructure i WHERE i.scan_id = $1 ${filterSql})
        SELECT i.org AS provider, COUNT(DISTINCT i.ip)::int AS "totalIPs",
          COUNT(DISTINCT t.host)::int AS "totalHosts", COUNT(DISTINCT i.country)::int AS countries,
          COUNT(DISTINCT i.asn)::int AS asns
        FROM scoped_ips i LEFT JOIN targets t ON t.scan_id = i.scan_id AND t.ip = i.ip
        WHERE i.org IS NOT NULL GROUP BY i.org
        ORDER BY "totalIPs" DESC, i.org ASC LIMIT 100
      `).all<InfrastructureMapResponse["providers"][number]>(...params),
      this.db.prepare(`
        SELECT COUNT(DISTINCT i.ip)::int AS total
        FROM infrastructure i WHERE i.scan_id = $1 ${filterSql}
      `).get<{ total: number }>(...params),
      this.db.prepare(`
        SELECT i.ip AS ip, i.asn AS asn, i.asn_owner AS "asnOwner", i.asname AS asname,
          i.org AS org, i.reverse AS reverse, i.country AS country, i.region AS region,
          i.hosting AS hosting, i.iscloud AS "isCloud", i.isproxy AS "isProxy",
          i.ip_api_enriched AS "isEnriched", i.ip_api_enriched_at AS "enrichedAt",
          COUNT(DISTINCT t.host)::int AS "hostsTotal",
          ARRAY_REMOVE(ARRAY_AGG(DISTINCT t.webserver), NULL) AS servers
        FROM infrastructure i LEFT JOIN targets t ON t.scan_id = i.scan_id AND t.ip = i.ip
        WHERE i.scan_id = $1 ${filterSql}
        GROUP BY i.scan_id, i.ip
        ORDER BY i.ip ASC LIMIT $5 OFFSET $6
      `).all<Record<string, unknown>>(...params, query.pageSize, offset),
    ]);

    const totalItems = ipCount?.total ?? 0;
    const toNullableBoolean = (value: unknown): boolean | null =>
      value === null || value === undefined ? null : Number(value) === 1;
    return {
      scanId,
      summary: summary ?? {},
      countries: countryRows,
      regions: regionRows.map((row) => ({ ...row, asns: row.asns ?? [] })),
      asns: asnRows.map((row) => ({ ...row, providers: row.providers ?? [] })),
      servers: serverRows,
      providers: providerRows,
      ipInventory: {
        items: ipRows.map((row) => ({
          ...row,
          hosting: toNullableBoolean(row.hosting),
          isCloud: toNullableBoolean(row.isCloud),
          isProxy: toNullableBoolean(row.isProxy),
          isEnriched: Number(row.isEnriched) === 1,
          servers: row.servers ?? [],
        })),
        pagination: {
          page: query.page,
          pageSize: query.pageSize,
          totalItems,
          totalPages: Math.ceil(totalItems / query.pageSize),
          hasNext: query.page * query.pageSize < totalItems,
          hasPrevious: query.page > 1,
        },
      },
    };
  }

}
