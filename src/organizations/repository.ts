import type { PostgresDatabase, QueryRow } from "../../infra/postgres";
import type {
  GrantedRole,
  InvitationRole,
  InvitationRow,
  InvitationStatus,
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
const INVITATION_ROLES: readonly InvitationRole[] = [
  "viewer",
  "internal_owner",
  "external_auditor",
];

const INVITATION_STATUSES: readonly InvitationStatus[] = ["PENDING", "ACCEPTED", "EXPIRED"];
const GRANTED_ROLE: readonly GrantedRole[] = [
  "banned",
  "external_auditor",
  "internal_owner",
  "viewer",
];
function isGrantedRole(value: unknown): value is GrantedRole {
  return typeof value == "string" && (GRANTED_ROLE as readonly string[]).includes(value);
}

function isInvitationRole(value: unknown): value is InvitationRole {
  return typeof value === "string" && (INVITATION_ROLES as readonly string[]).includes(value);
}

function isInvitationStatus(value: unknown): value is InvitationStatus {
  return typeof value === "string" && (INVITATION_STATUSES as readonly string[]).includes(value);
}

function parseInvitationRow(row: QueryRow): InvitationRow {
  if (
    typeof row.id !== "number" ||
    typeof row.tenant_id !== "number" ||
    typeof row.organization_id !== "number" ||
    typeof row.email !== "string" ||
    typeof row.token !== "string" ||
    !isInvitationRole(row.role) ||
    (row.invited_by !== null && typeof row.invited_by !== "number") ||
    !isInvitationStatus(row.status) ||
    typeof row.accepted !== "number" ||
    (row.accepted_by !== null && typeof row.accepted_by !== "number") ||
    (row.expires_at !== null && typeof row.expires_at !== "string") ||
    typeof row.created_at !== "string"
  ) {
    throw new Error("[REPOSITORY ERROR] Fila inválida en InvitationRow");
  }

  return {
    id: row.id,
    tenant_id: row.tenant_id,
    organization_id: row.organization_id,
    email: row.email,
    token: row.token,
    role: row.role,
    invited_by: row.invited_by,
    status: row.status,
    accepted: row.accepted,
    accepted_by: row.accepted_by,
    expires_at: row.expires_at,
    created_at: row.created_at,
  };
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
    // Si es nueva, usamos el nombre del dominio como nombre temporal de la orga
    await this.createToken(domain);
    const created = await this.findByDomain(domain);
    if (!created) throw new Error("No se pudo crear la organización");
    return created.id;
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
  async linkTenant(
    tenantId: number,
    organizationId: number,
    userId: number,
    role: string = "internal_owner",
    invitedByUserId?: number | null,
  ): Promise<void> {
    await this.db.transaction(async (): Promise<void> => {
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
        if (existingOwner) return;
      }

      const sql = `
        INSERT INTO tenant_organizations (
          tenant_id, organization_id, user_id, granted_role, invited_by
        )
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id, organization_id, user_id)
        DO UPDATE SET
          granted_role = excluded.granted_role,
          invited_by = COALESCE(excluded.invited_by, tenant_organizations.invited_by)
      `;
      await this.db
        .prepare(sql)
        .run(tenantId, organizationId, userId, role, invitedByUserId ?? null);
    });
  }

  /**
   * Claims organization ownership once. Locking the organization row serializes
   * competing claims so only one membership can become internal_owner.
   */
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

  // Invitations
  async createInvitation(
    tenantId: number,
    organizationId: number,
    email: string,
    token: string,
    role: string,
    invitedByUserId: number,
    expiresAt: string | null,
  ): Promise<number | null> {
    const normalizedEmail = email.trim().toLowerCase();
    return this.db.transaction(async (): Promise<number | null> => {
      const lockKey = `${tenantId}:${organizationId}:${normalizedEmail}`;
      await this.db.prepare("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))").get(lockKey);

      const pending = await this.db
        .prepare(
          `SELECT id FROM invitations
           WHERE tenant_id = $1 AND organization_id = $2
             AND LOWER(BTRIM(email)) = $3 AND status = 'PENDING'
           LIMIT 1`,
        )
        .get<{ id: number }>(tenantId, organizationId, normalizedEmail);
      if (pending) return null;

      const sql = `
      INSERT INTO invitations (
        tenant_id, organization_id, email, token, role, invited_by, status, expires_at
      ) VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', $7)
      RETURNING id
    `;
      const res = await this.db.prepare(sql).get<{
        id: number;
      }>(tenantId, organizationId, normalizedEmail, token, role, invitedByUserId, expiresAt);
      if (!res) throw new Error("PostgreSQL no devolvió el ID de la invitación");
      return res.id;
    });
  }

  async findInvitationByToken(token: string): Promise<InvitationRow | null> {
    const sql = `SELECT * FROM invitations WHERE token = $1 LIMIT 1`;
    const row = await this.db.prepare(sql).get(token);
    if (!row) return null;
    return parseInvitationRow(row);
  }

  async findPendingInvitations(tenantId: number, organizationId: number): Promise<InvitationRow[]> {
    const sql = `SELECT * FROM invitations WHERE tenant_id = $1 AND organization_id = $2 AND status = 'PENDING'`;
    const rows = await this.db.prepare(sql).all<InvitationRow>(tenantId, organizationId);
    return rows;
  }

  async markInvitationAccepted(invitationId: number, acceptedByUserId: number): Promise<boolean> {
    const sql = `UPDATE invitations SET status = 'ACCEPTED', accepted = 1, accepted_by = $1 WHERE id = $2 AND status = 'PENDING'`;
    const res = await this.db.prepare(sql).run(acceptedByUserId, invitationId);
    return res.changes > 0;
  }

  async markInvitationRejected(invitationId: number): Promise<boolean> {
    const sql = `UPDATE invitations SET status = 'REJECTED' WHERE id = $1 AND status = 'PENDING'`;
    const res = await this.db.prepare(sql).run(invitationId);
    return res.changes > 0;
  }

  async revokeInvitation(invitationId: number): Promise<boolean> {
    const sql = `UPDATE invitations SET status = 'REVOKED' WHERE id = $1 AND status = 'PENDING'`;
    const res = await this.db.prepare(sql).run(invitationId);
    return res.changes > 0;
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
}
