import { Database } from "bun:sqlite";
import type { GrantedRole, InvitationRow, MemberDTO, OrganizationRow } from "../types";

export class SQLiteOrganizationRepository {
  constructor(private db: Database) {}

  async findByDomain(domain: string): Promise<OrganizationRow | null> {
    const sql = `
      SELECT id, name, root_domain as rootDomain, verification_token, verified 
      FROM organizations 
      WHERE root_domain = ?
    `;

    const result = this.db.query<OrganizationRow, [string]>(sql).get(domain);

    return result;
  }

  async create(name: string, domain: string, token: string): Promise<number | bigint> {
    const sql = `INSERT INTO organizations (name, root_domain,verification_token) VALUES (?, ?,?)`;
    const result = this.db.prepare(sql).run(name, domain, token);
    return result.lastInsertRowid;
  }

  // En tu SQLiteOrganizationRepository
  async createToken(domain: string): Promise<string> {
    const existing = await this.findByDomain(domain);

    if (existing) {
      // Si ya existe, le asignamos/actualizamos el token si no tenía
      const uniqueToken = existing.verification_token || `radar-challenge-${crypto.randomUUID()}`;

      const updateSql = `
      UPDATE organizations 
      SET verification_token = ? 
      WHERE root_domain = ?
    `;
      this.db.prepare(updateSql).run(uniqueToken, domain);
      return uniqueToken;
    }

    // Si no existe, la creamos normalmente
    const uniqueToken = `radar-challenge-${crypto.randomUUID()}`;
    await this.create(domain, domain, uniqueToken);
    return uniqueToken;
  }

  async findOrCreate(domain: string): Promise<number> {
    const existing = (await this.findByDomain(domain)) as { id: number } | undefined;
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
  ): Promise<
    | {
        organization_id: number;
        root_domain: string;
        verified: number;
        granted_role: string;
      }
    | undefined
  > {
    const sql = `
      SELECT 
        o.id AS organization_id, 
        o.root_domain, 
        o.verified, 
        to_rel.granted_role
      FROM organizations o
      INNER JOIN tenant_organizations to_rel ON o.id = to_rel.organization_id
      WHERE o.root_domain = ? 
        AND to_rel.user_id = ? 
        AND to_rel.tenant_id = ?
      LIMIT 1;
    `;

    const row = this.db.prepare(sql).get(domain, userId, tenantId) as
      | {
          organization_id: number;
          root_domain: string;
          verified: number;
          granted_role: string;
        }
      | undefined;

    return row ?? undefined;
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
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(tenant_id, user_id, organization_id) 
    DO UPDATE SET 
      granted_role = excluded.granted_role,
      invited_by = COALESCE(excluded.invited_by, tenant_organizations.invited_by)
  `;
    this.db.prepare(sql).run(tenantId, organizationId, userId, role, invitedByUserId ?? null);
  }

  // 2. Marcar la organización como verificada
  async markAsVerified(organizationId: number): Promise<void> {
    const sql = `UPDATE organizations SET verified = 1 WHERE id = ?`;
    this.db.prepare(sql).run(organizationId);
  }

  // 3. Verificar si un Tenant tiene acceso a una Organización (Autorización)
  // sin usar ----
  async isTenantOwner(tenantId: number, organizationId: number): Promise<boolean> {
    const sql = `
      SELECT 1 FROM tenant_organizations 
      WHERE tenant_id = ? AND organization_id = ?
    `;
    const result = this.db.query(sql).get(tenantId, organizationId);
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
    SET granted_role = ? 
    WHERE tenant_id = ? AND organization_id = ? AND user_id = ?
  `;

    const result = this.db.prepare(sql).run(role, tenantId, organizationId, userId);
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
    VALUES (?, ?, ?, ?, ?)
  `;
    const result = this.db
      .prepare(sql)
      .run(tenantId, organizationId, userId, role, invitedByUserId);
    return result.changes > 0;
  }

  async getMemberRole(
    userId: number,
    organizationId: number,
  ): Promise<{
    grantedRole: GrantedRole;
    orgDomain: string;
    organizationId: number;
  } | null> {
    const sql = `
      SELECT
        to_rel.granted_role AS grantedRole,
        o.root_domain AS orgDomain,
        to_rel.organization_id AS organizationId
      FROM tenant_organizations to_rel
      JOIN organizations o ON o.id = to_rel.organization_id
      WHERE to_rel.user_id = ? AND to_rel.organization_id = ?
      LIMIT 1;
    `;

    const row = this.db.prepare(sql).get(userId, organizationId) as
      | { grantedRole: GrantedRole; orgDomain: string; organizationId: number }
      | undefined;

    return row ?? null;
  }
  async getAllMembersByOrgId(organizationId: number, tenantId: number): Promise<MemberDTO[]> {
    const sql = `
      SELECT 
        u.id as userId,
        u.email,
        to_rel.granted_role as grantedRole,
        to_rel.created_at as joinedAt,
        inviter.email as invitedByEmail
      FROM tenant_organizations to_rel
      JOIN users u ON to_rel.user_id = u.id
      LEFT JOIN users inviter ON to_rel.invited_by = inviter.id
      WHERE to_rel.organization_id = ? AND to_rel.tenant_id = ?
    `;

    const rows = this.db.prepare(sql).all(organizationId, tenantId) as MemberDTO[];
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
  ): Promise<number> {
    const sql = `
      INSERT INTO invitations (
        tenant_id, organization_id, email, token, role, invited_by, status, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)
    `;
    const res = this.db
      .prepare(sql)
      .run(tenantId, organizationId, email, token, role, invitedByUserId, expiresAt);
    return Number(res.lastInsertRowid);
  }

  async findInvitationByToken(token: string): Promise<InvitationRow | null> {
    const sql = `SELECT * FROM invitations WHERE token = ? LIMIT 1`;
    const row = this.db.prepare(sql).get(token) as InvitationRow | undefined;
    return row ?? null;
  }

  async findPendingInvitations(tenantId: number, organizationId: number): Promise<InvitationRow[]> {
    const sql = `SELECT * FROM invitations WHERE tenant_id = ? AND organization_id = ? AND status = 'PENDING'`;
    const rows = this.db.prepare(sql).all(tenantId, organizationId) as InvitationRow[];
    return rows;
  }

  async markInvitationAccepted(invitationId: number, acceptedByUserId: number): Promise<boolean> {
    const sql = `UPDATE invitations SET status = 'ACCEPTED', accepted = 1, accepted_by = ? WHERE id = ? AND status = 'PENDING'`;
    const res = this.db.prepare(sql).run(acceptedByUserId, invitationId);
    return res.changes > 0;
  }

  async markInvitationRejected(invitationId: number): Promise<boolean> {
    const sql = `UPDATE invitations SET status = 'REJECTED' WHERE id = ? AND status = 'PENDING'`;
    const res = this.db.prepare(sql).run(invitationId);
    return res.changes > 0;
  }

  async revokeInvitation(invitationId: number): Promise<boolean> {
    const sql = `UPDATE invitations SET status = 'REVOKED' WHERE id = ? AND status = 'PENDING'`;
    const res = this.db.prepare(sql).run(invitationId);
    return res.changes > 0;
  }
  createUnverifiedOrg(domain: string): number {
    const insertSql = `
      INSERT INTO organizations (name, root_domain, verified) 
      VALUES (?, ?, 0)
    `;
    const result = this.db.prepare(insertSql).run(domain, domain);
    return Number(result.lastInsertRowid);
  }
}
