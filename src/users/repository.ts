import type { PostgresDatabase } from "../../infra/postgres";
import type { UserRow, UserSessionPayload } from "../types";

export class PostgresUserRepository {
  constructor(private db: PostgresDatabase) {}

  private normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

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
          password_hash,
          status
        ) VALUES ($1, $2, $3, $4)
        RETURNING id
      `;

      // Normalización uniforme al crear
      const cleanEmail = this.normalizeEmail(email);
      const user = (await this.db
        .prepare(sql)
        .get(tenant_id, cleanEmail, password_hash, "active")) as {
        id: number;
      };
      return user.id;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Error al crear usuario");
      throw e;
    }
  }

  async findUserByEmail(email: string): Promise<UserRow | undefined> {
    try {
      const sql = `
      SELECT 
        u.id, 
        u.tenant_id, 
        u.email, 
        u.password_hash, 
        u.role, 
        u.status,
        t.tenant_type
      FROM users u
      INNER JOIN tenants t ON u.tenant_id = t.id
      WHERE u.email = $1
    `;

      const cleanEmail = this.normalizeEmail(email);
      const user = (await this.db.prepare(sql).get(cleanEmail)) as UserRow | undefined;
      return user;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Error al buscar usuario por email", e);
      throw e;
    }
  }

  async activateUser(userId: number): Promise<void> {
    try {
      const sql = `UPDATE users SET status = 'active' WHERE id = $1`;
      await this.db.prepare(sql).run(userId);
    } catch (e) {
      console.error(`[REPOSITORY ERROR] Error al activar usuario (${userId})`);
      throw e;
    }
  }

  async getUserSessionData(userId: number): Promise<UserSessionPayload | undefined> {
    try {
      const sql = `
      SELECT 
          u.id AS "userId",
          u.email,
          u.role AS "userRole",
          u.status AS "userStatus",
          u.tenant_id AS "tenantId",
          t.name AS "tenantName",
          t.tenant_type AS "tenantType",
          t.plan_tier AS "planTier",
          COALESCE(
              (
                    SELECT json_agg(
                      json_build_object(
                          'organization_id', o.id,
                          'organization_name', o.name,
                          'root_domain', o.root_domain,
                          'verified', o.verified,
                          'granted_role', to_rel.granted_role
                      )
                  )::text
                  FROM tenant_organizations to_rel
                  JOIN organizations o ON to_rel.organization_id = o.id
                  WHERE to_rel.tenant_id = u.tenant_id AND to_rel.user_id = u.id
              ),
              '[]'
          ) AS "associatedDomains"
      FROM users u
      JOIN tenants t ON u.tenant_id = t.id
      WHERE u.id = $1;
    `;

      const row = (await this.db.prepare(sql).get(userId)) as UserSessionPayload | undefined;

      if (!row) return undefined;

      return {
        ...row,
        associatedDomains:
          typeof row.associatedDomains === "string" ? JSON.parse(row.associatedDomains) : [],
      };
    } catch (e) {
      console.error(
        `[REPOSITORY ERROR] Falló al construir el mapa de sesión del usuario ${userId}`,
      );
      throw e;
    }
  }
}
