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
} from "../types";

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
    invitedByUserId?: number | null, // 👈 Parámetro opcional
  ): Promise<void> {
    const sql = `
    INSERT INTO tenant_organizations (
      tenant_id, organization_id, user_id, granted_role, invited_by
    )
    VALUES ($1, $2, $3, $4, $5)
    ON CONFLICT(tenant_id, user_id, organization_id)
    DO UPDATE SET
      granted_role = excluded.granted_role,
      invited_by = COALESCE(excluded.invited_by, tenant_organizations.invited_by)
  `;
    await this.db.prepare(sql).run(tenantId, organizationId, userId, role, invitedByUserId ?? null);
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
    const sql = `
    UPDATE tenant_organizations
    SET granted_role = $1
    WHERE tenant_id = $2 AND organization_id = $3 AND user_id = $4
  `;

    const result = await this.db.prepare(sql).run(role, tenantId, organizationId, userId);
    return result.changes > 0;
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
    VALUES ($1, $2, $3, $4, $5)
  `;
    const result = await this.db
      .prepare(sql)
      .run(tenantId, organizationId, userId, role, invitedByUserId);
    return result.changes > 0;
  }

  async getMemberRole(
    userId: number,
    organizationId: number,
  ): Promise<OrganizationMemberRole | null> {
    const sql = `
      SELECT
        to_rel.granted_role AS "grantedRole",
        o.root_domain AS "orgDomain",
        to_rel.organization_id AS "organizationId"
      FROM tenant_organizations to_rel
      JOIN organizations o ON o.id = to_rel.organization_id
      WHERE to_rel.user_id = $1 AND to_rel.organization_id = $2
      LIMIT 1;
    `;

    const row = await this.db.prepare(sql).get(userId, organizationId);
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
}
