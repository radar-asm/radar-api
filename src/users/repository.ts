import type { PostgresDatabase, QueryRow } from "../../infra/postgres";
import type {
  GrantedRole,
  PlanTier,
  TenantType,
  UserRole,
  UserRow,
  UserSessionPayload,
  UserStatus,
} from "../types";

const USER_ROLES: readonly UserRole[] = ["user", "platform_admin", "support"];
const USER_STATUSES: readonly UserStatus[] = ["active", "unverified", "suspended"];
const TENANT_TYPES: readonly TenantType[] = ["company_internal", "mssp_auditor"];
const PLAN_TIERS: readonly PlanTier[] = ["free", "premium"];

function isUserRole(value: unknown): value is UserRole {
  return typeof value === "string" && (USER_ROLES as readonly string[]).includes(value);
}

function isUserStatus(value: unknown): value is UserStatus {
  return typeof value === "string" && (USER_STATUSES as readonly string[]).includes(value);
}

function isTenantType(value: unknown): value is TenantType {
  return typeof value === "string" && (TENANT_TYPES as readonly string[]).includes(value);
}
function isPlanTier(value: unknown): value is PlanTier {
  return typeof value === "string" && (PLAN_TIERS as readonly string[]).includes(value);
}
function parseUserRow(row: QueryRow): UserRow {
  if (
    typeof row.id !== "number" ||
    typeof row.tenant_id !== "number" ||
    typeof row.email !== "string" ||
    typeof row.password_hash !== "string" ||
    !isUserRole(row.role) ||
    !isUserStatus(row.status) ||
    !isTenantType(row.tenant_type)
  ) {
    throw new Error("[REPOSITORY ERROR] Fila de usuario inválida en base de datos");
  }

  return {
    id: row.id,
    tenant_id: row.tenant_id,
    email: row.email,
    password_hash: row.password_hash,
    role: row.role,
    status: row.status,
    tenant_type: row.tenant_type,
  };
}

const GRANTED_ROLES: readonly GrantedRole[] = [
  "internal_owner",
  "external_auditor",
  "viewer",
  "banned",
];

function isGrantedRole(value: unknown): value is GrantedRole {
  return typeof value === "string" && (GRANTED_ROLES as readonly string[]).includes(value);
}

function parseAssociatedDomains(raw: unknown): UserSessionPayload["associatedDomains"] {
  if (typeof raw !== "string") {
    return [];
  }

  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new Error("[REPOSITORY ERROR] associatedDomains no es un array JSON válido");
  }

  return parsed.map((item: unknown) => {
    if (typeof item !== "object" || item === null) {
      throw new Error("[REPOSITORY ERROR] Elemento inválido en associatedDomains");
    }

    const entry = item as Record<string, unknown>;
    if (
      typeof entry.organization_id !== "number" ||
      typeof entry.organization_name !== "string" ||
      typeof entry.root_domain !== "string" ||
      typeof entry.verified !== "number" ||
      !isGrantedRole(entry.granted_role)
    ) {
      throw new Error("[REPOSITORY ERROR] Estructura inválida en associatedDomains");
    }

    return {
      organization_id: entry.organization_id,
      organization_name: entry.organization_name,
      root_domain: entry.root_domain,
      verified: entry.verified,
      granted_role: entry.granted_role,
    };
  });
}

function parseUserSessionPayload(row: QueryRow): UserSessionPayload {
  if (
    typeof row.userId !== "number" ||
    typeof row.email !== "string" ||
    typeof row.userRole !== "string" ||
    !isUserStatus(row.userStatus) ||
    typeof row.tenantId !== "number" ||
    typeof row.tenantName !== "string" ||
    !isTenantType(row.tenantType) ||
    !isPlanTier(row.planTier)
  ) {
    throw new Error("[REPOSITORY ERROR] Fila de sesión de usuario inválida en base de datos");
  }

  return {
    userId: row.userId,
    email: row.email,
    userRole: row.userRole,
    userStatus: row.userStatus,
    tenantId: row.tenantId,
    tenantName: row.tenantName,
    tenantType: row.tenantType,
    planTier: row.planTier,
    associatedDomains: parseAssociatedDomains(row.associatedDomains),
  };
}

export class PostgresUserRepository {
  constructor(private db: PostgresDatabase) {}

  async countUsersByTenant(tenantId: number): Promise<number> {
    const result = await this.db
      .prepare("SELECT COUNT(*)::int AS count FROM users WHERE tenant_id = $1")
      .get<{ count: number }>(tenantId);
    return result?.count ?? 0;
  }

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
      const rawUser = await this.db.prepare(sql).get(cleanEmail);
      if (!rawUser) {
        return undefined;
      }

      return parseUserRow(rawUser);
    } catch (e) {
      console.error("[REPOSITORY ERROR] Error al buscar usuario por email", e);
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
                  WHERE to_rel.user_id = u.id
                    AND (t.tenant_type = 'mssp_auditor' OR to_rel.tenant_id = u.tenant_id)
              ),
              '[]'
          ) AS "associatedDomains"
      FROM users u
      JOIN tenants t ON u.tenant_id = t.id
      WHERE u.id = $1;
    `;

      const row = await this.db.prepare(sql).get(userId);

      if (!row) return undefined;

      return parseUserSessionPayload(row);
    } catch (e) {
      console.error(
        `[REPOSITORY ERROR] Falló al construir el mapa de sesión del usuario ${userId}`,
      );
      throw e;
    }
  }
}
