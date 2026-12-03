import { normalizeDate } from "../../helpers/normalizeDate";
import type { PostgresDatabase, QueryRow } from "../../infra/postgres";
import type { GrantedRole, PlanTier, TenantRow, TenantType } from "../types";

// 1. Interfaz para el resultado crudo de la SQL Query
interface UserOrganizationRow {
  organization_id: number;
  organization_name: string;
  root_domain: string;
  verified: number;
  granted_role: string;
  last_scan_id: number | null;
}

// 2. Interfaz o Tipo para el DTO final retornado por la función
export interface UserOrganizationDTO {
  organization_id: number;
  organization_name: string;
  root_domain: string;
  verified: number;
  granted_role: GrantedRole;
  last_scan_id: number | null;
}

const PLAN_TIERS: readonly PlanTier[] = ["free", "premium"];
const TENANT_TYPES: readonly TenantType[] = ["company_internal", "mssp_auditor"];

function isTenantType(value: unknown): value is TenantType {
  return typeof value === "string" && (TENANT_TYPES as readonly string[]).includes(value);
}

function isPlanTier(value: unknown): value is PlanTier {
  return typeof value === "string" && (PLAN_TIERS as readonly string[]).includes(value);
}

function parseTenantRow(row: QueryRow): TenantRow {
  const normalizedCreatedAt = normalizeDate(row.created_at);
  if (
    typeof row.id !== "number" ||
    typeof row.name !== "string" ||
    !isPlanTier(row.plan_tier) ||
    (row.stripe_customer_id !== null && typeof row.stripe_customer_id !== "string") ||
    !isTenantType(row.tenant_type) ||
    !normalizedCreatedAt
  ) {
    throw new Error("[REPOSITORY ERROR] Fila inválida en TenantRow");
  }

  return {
    id: row.id,
    name: row.name,
    plan_tier: row.plan_tier,
    stripe_customer_id: row.stripe_customer_id,
    tenant_type: row.tenant_type,
    created_at: normalizedCreatedAt,
  };
}

export class PostgresTenantRepository {
  constructor(private db: PostgresDatabase) {}

  async createTenant({
    name,
    tenantType = "company_internal",
  }: {
    name: string;
    tenantType: TenantType;
  }): Promise<number> {
    try {
      const sql = `INSERT INTO tenants (name, tenant_type) VALUES ($1, $2) RETURNING id`;
      const result = (await this.db.prepare(sql).get(name, tenantType)) as { id: number };
      return result.id;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al crear el tenant:", e);
      throw e;
    }
  }

  /**
   * Returns the single non-demo tenant used by a self-hosted installation.
   * The advisory transaction lock prevents concurrent first signups from creating duplicates.
   */
  async getOrCreateSelfHostedTenant(name: string): Promise<number> {
    await this.db
      .prepare("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
      .get("radar:self-hosted:tenant");

    const existing = await this.db
      .prepare(
        "SELECT id FROM tenants WHERE COALESCE(is_demo, FALSE) = FALSE ORDER BY id ASC LIMIT 1",
      )
      .get<{ id: number }>();

    if (existing) {
      await this.db
        .prepare(
          "UPDATE tenants SET plan_tier = 'premium', tenant_type = 'company_internal' WHERE id = $1",
        )
        .run(existing.id);
      return existing.id;
    }

    const created = await this.db
      .prepare(
        "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, 'company_internal', 'premium') RETURNING id",
      )
      .get<{ id: number }>(name);

    if (!created) throw new Error("No se pudo crear el tenant self-hosted.");
    return created.id;
  }

  async isDemoTenant(tenantId: number): Promise<boolean> {
    const row = await this.db
      .prepare(`SELECT is_demo AS "isDemo" FROM tenants WHERE id = $1`)
      .get<{ isDemo: boolean }>(tenantId);
    return row?.isDemo === true;
  }

  /** True when the domain belongs to an organization linked to the demo tenant. */
  async isDemoOrganizationDomain(rootDomain: string): Promise<boolean> {
    const row = await this.db
      .prepare(
        `SELECT EXISTS (
           SELECT 1 FROM organizations o
           JOIN tenant_organizations membership ON membership.organization_id = o.id
           JOIN tenants t ON t.id = membership.tenant_id
           WHERE o.root_domain = $1 AND t.is_demo = TRUE
         ) AS "isDemo"`,
      )
      .get<{ isDemo: boolean }>(rootDomain);
    return row?.isDemo === true;
  }

  async linkOrganization(
    tenantId: number,
    organizationId: number,
    userId: number,
    grantedRole: GrantedRole = "external_auditor", // 🟢 Rol restringido por contrato
  ): Promise<void> {
    try {
      const sql = `
        INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (tenant_id, organization_id, user_id) DO NOTHING
      `;
      await this.db.prepare(sql).run(tenantId, organizationId, userId, grantedRole);
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al vincular tenant con organización:", e);
      throw e;
    }
  }

  async getTenantById(tenantId: number): Promise<TenantRow | undefined> {
    try {
      const sql = `SELECT id, name, plan_tier, stripe_customer_id, tenant_type, created_at FROM tenants WHERE id = $1`;
      const tenant = await this.db.prepare(sql).get(tenantId);

      if (!tenant) return undefined;

      return parseTenantRow(tenant);
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al buscar tenant por ID:", e);
      throw e;
    }
  }

  // sin usar
  // async getMonthlyScanCount(tenantId: number): Promise<number> {
  //   try {
  //     const sql = `
  //     SELECT COUNT(*) AS total
  //     FROM scans
  //     WHERE tenant_id = $1
  //       AND date_trunc('month', created_at) = date_trunc('month', CURRENT_TIMESTAMP)
  //   `;

  //     const result = await this.db.prepare(sql).get(tenantId);
  //     return result ? result.total : 0;
  //   } catch (e) {
  //     console.error("[REPOSITORY ERROR] Falló al contar escaneos mensuales:", e);
  //     throw e;
  //   }
  // }

  async getUserOrganizations(
    tenantId: number,
    userId: number,
    tenantType: TenantType,
  ): Promise<UserOrganizationDTO[]> {
    const query = `
      SELECT
        o.id AS organization_id,
        o.name AS organization_name,
        o.root_domain,
        o.verified,
        t_org.granted_role,
        (
          SELECT s.id
          FROM scans s
          WHERE s.organization_id = o.id AND s.tenant_id = t_org.tenant_id
          ORDER BY s.created_at DESC, s.id DESC
          LIMIT 1
        ) AS last_scan_id
      FROM tenant_organizations t_org
      INNER JOIN organizations o ON t_org.organization_id = o.id
      WHERE t_org.user_id = $1
        AND ($2::boolean OR t_org.tenant_id = $3)
      ORDER BY o.name ASC
    `;

    // An auditor belongs to the inviting organizations' tenant_organizations
    // rows, not to the auditor's own tenant. Its user_id is the stable scope.
    const rows = await this.db
      .prepare(query)
      .all<UserOrganizationRow>(userId, tenantType === "mssp_auditor", tenantId);

    return rows.map(
      (row): UserOrganizationDTO => ({
        organization_id: row.organization_id,
        organization_name: row.organization_name,
        root_domain: row.root_domain,
        verified: row.verified,
        granted_role: row.granted_role as GrantedRole,
        last_scan_id: row.last_scan_id ?? null,
      }),
    );
  }
}
