import { Database } from "bun:sqlite";
import type { GrantedRole, TenantRow, TenantType } from "../types";

export class SQLiteTenantRepository {
  constructor(private db: Database) {}

  async createTenant({
    name,
    tenantType = "company_internal",
  }: {
    name: string;
    tenantType: TenantType; // 🟢 Tipado estricto del negocio
  }): Promise<number> {
    try {
      const sql = `INSERT INTO tenants (name, tenant_type) VALUES (?, ?)`;
      const result = this.db.prepare(sql).run(name, tenantType);

      // Convertimos explícitamente a number ya que SQLite en Bun maneja ids numéricos
      return Number(result.lastInsertRowid);
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al crear el tenant:", e);
      throw e;
    }
  }

  async linkOrganization(
    tenantId: number,
    organizationId: number,
    userId: number,
    grantedRole: GrantedRole = "external_auditor", // 🟢 Rol restringido por contrato
  ): Promise<void> {
    try {
      const sql = `
        INSERT OR IGNORE INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role)
        VALUES (?, ?, ?, ?)
      `;
      this.db.prepare(sql).run(tenantId, organizationId, userId, grantedRole);
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al vincular tenant con organización:", e);
      throw e;
    }
  }

  async getTenantById(tenantId: number): Promise<TenantRow | undefined> {
    try {
      const sql = `SELECT id, name, plan_tier, stripe_customer_id, tenant_type, created_at FROM tenants WHERE id = ?`;
      const tenant = this.db.prepare(sql).get(tenantId) as TenantRow | null | undefined;

      return tenant ?? undefined;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al buscar tenant por ID:", e);
      throw e;
    }
  }

  getMonthlyScanCount(tenantId: number): number {
    try {
      const sql = `
        SELECT COUNT(*) AS total 
        FROM scans 
        WHERE tenant_id = ? 
          AND strftime('%Y-%m', created_at) = strftime('%Y-%m', 'now')
      `;

      const result = this.db.prepare(sql).get(tenantId) as { total: number } | undefined;
      return result ? result.total : 0;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al contar escaneos mensuales:", e);
      throw e;
    }
  }
}
