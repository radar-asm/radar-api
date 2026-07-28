// src/infra/repositories/SQLiteOrganizationRepository.ts
import { Database } from "bun:sqlite";
import type { GrantedRole, OrganizationRow } from "../types";

// mover el container eliminarlo y poner los exports a los pies, luego consumir el servicio aca
export class SQLiteOrganizationRepository {
  constructor(private db: Database) {}

  // Buscar una organización por su dominio (ej: mercadolibre.com)
  async findByDomain(domain: string): Promise<OrganizationRow | null> {
    const sql = `
      SELECT id, name, root_domain as rootDomain, verification_token, verified 
      FROM organizations 
      WHERE root_domain = ?
    `;

    const result = this.db.query<OrganizationRow, [string]>(sql).get(domain);

    return result;
  }

  // Crear la organización si es nueva
  async create(name: string, domain: string, token: string): Promise<number | bigint> {
    const sql = `INSERT INTO organizations (name, root_domain,verification_token) VALUES (?, ?,?)`;
    const result = this.db.prepare(sql).run(name, domain, token);
    return result.lastInsertRowid;
  }

  // El método inteligente: Buscar o Crear (Para usar en tu controlador de escaneos)
  async findOrCreate(domain: string): Promise<number> {
    const existing = (await this.findByDomain(domain)) as { id: number } | undefined;
    if (existing) {
      return existing.id;
    }
    // Si es nueva, usamos el nombre del dominio como nombre temporal de la orga
    const uniqueToken = `radar-challenge-${crypto.randomUUID()}`;
    const newId = await this.create(domain, domain, uniqueToken);
    return Number(newId);
  }

  // 1. Vincular un Tenant como dueño/miembro de una Organización
  async linkTenant(
    tenantId: number,
    organizationId: number,
    userId: number,
    role: string = "internal_owner",
  ): Promise<void> {
    const sql = `
      INSERT INTO tenant_organizations (tenant_id,user_id, organization_id, granted_role)
      VALUES (?, ?, ?)
      ON CONFLICT(tenant_id,user_id, organization_id) DO UPDATE SET granted_role = excluded.granted_role
    `;
    this.db.prepare(sql).run(tenantId, userId, organizationId, role);
  }

  // 2. Marcar la organización como verificada
  async markAsVerified(organizationId: number): Promise<void> {
    const sql = `UPDATE organizations SET verified = 1 WHERE id = ?`;
    this.db.prepare(sql).run(organizationId);
  }

  // 3. Verificar si un Tenant tiene acceso a una Organización (Autorización)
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

  getMemberRole(userId: number, organizationId: number): GrantedRole | null {
    const sql = `
      SELECT granted_role 
      FROM tenant_organizations 
      WHERE user_id = ? AND organization_id = ?
      LIMIT 1;
    `;

    // .get() ejecuta la consulta y devuelve directamente la primera fila como objeto
    const row = this.db.prepare(sql).get(userId, organizationId) as
      | { granted_role: GrantedRole }
      | undefined;

    return row ? row.granted_role : null;
  }
}
