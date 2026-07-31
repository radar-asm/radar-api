import { Database } from "bun:sqlite";
import type { UserRow, UserSessionPayload } from "../types";

export class SQLiteUserRepository {
  constructor(private db: Database) {}

  async createNewUser({
    tenant_id,
    email,
    password_hash,
  }: {
    tenant_id: number;
    email: string;
    password_hash: string;
  }): Promise<number | bigint> {
    try {
      const sql = `
        INSERT INTO users (
          tenant_id,
          email,
          password_hash
        ) VALUES (?, ?, ?)
      `;

      const user_id = this.db.prepare(sql).run(tenant_id, email, password_hash);
      return user_id.lastInsertRowid;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Error al crear usuario:", e);
      throw e;
    }
  }

  // 🟢 EL MÉTODO QUE FALTABA: Buscar por Email
  async findUserByEmail(email: string): Promise<UserRow | undefined> {
    try {
      const sql = `
        SELECT 
          id, 
          tenant_id, 
          email, 
          password_hash, 
          role, 
          status 
        FROM users 
        WHERE email = ?
      `;

      const user = this.db.prepare(sql).get(email.trim().toLowerCase()) as UserRow | undefined;
      return user;
    } catch (e) {
      console.error(`[REPOSITORY ERROR] Error al buscar usuario por email (${email}):`, e);
      throw e;
    }
  }

  async activateUser(userId: number): Promise<void> {
    try {
      const sql = `UPDATE users SET status = 'active' WHERE id = ?`;
      this.db.prepare(sql).run(userId);
    } catch (e) {
      console.error(`[REPOSITORY ERROR] Error al activar usuario (${userId}):`, e);
      throw e;
    }
  }

  async getUserSessionData(userId: number): Promise<UserSessionPayload | undefined> {
    try {
      const sql = `
      SELECT 
          u.id AS userId,
          u.email,
          u.role AS userRole,
          u.status AS userStatus,
          u.tenant_id AS tenantId,
          t.name AS tenantName,
          t.tenant_type AS tenantType,
          t.plan_tier AS planTier,
          COALESCE(
              (
                  SELECT json_group_array(
                      json_object(
                          'organization_id', o.id,
                          'organization_name', o.name,
                          'root_domain', o.root_domain,
                          'verified', o.verified,
                          'granted_role', to_rel.granted_role
                      )
                  )
                  FROM tenant_organizations to_rel
                  JOIN organizations o ON to_rel.organization_id = o.id
                  WHERE to_rel.tenant_id = u.tenant_id
              ), 
              '[]'
          ) AS associatedDomains
      FROM users u
      JOIN tenants t ON u.tenant_id = t.id
      WHERE u.id = ?;
    `;

      // Ejecutamos la query en Bun:sqlite
      const row = this.db.prepare(sql).get(userId) as any | undefined;

      if (!row) return undefined;

      // 🟢 CRUCIAL: Como 'associatedDomains' viene como un string JSON plano desde SQLite,
      // lo parseamos a un objeto real de JS antes de pasarlo al Service/Controller.
      return {
        ...row,
        associatedDomains: JSON.parse(row.associatedDomains),
      };
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al construir el mapa de sesión del usuario:", e);
      throw e;
    }
  }
}
