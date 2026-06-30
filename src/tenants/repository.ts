import { Database } from "bun:sqlite";

export class SQLiteTenantRepository {
  constructor(private db: Database) {}
  async createTenant({
    name,
    tenantType,
  }: {
    name: string;
    tenantType: string;
  }): Promise<number | bigint> {
    try {
      // 🟢 Corregido: Dos columnas, dos signos de pregunta
      const sql = `INSERT INTO tenants (name, tenant_type) VALUES (?, ?)`;

      // 🟢 Argumentos sueltos, sin llaves de objeto ni arrays para que Bun no chille
      const result = this.db.prepare(sql).run(name, tenantType);

      return result.lastInsertRowid;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al crear el tenant:", e);
      throw e;
    }
  }
  // Adentro de tu SQLiteTenantRepository o un repositorio dedicado
  async linkOrganization(
    tenantId: number,
    organizationId: number,
    grantedRole: string = "external_auditor",
  ): Promise<void> {
    try {
      // 🟢 Mejorado con OR IGNORE: Si Pepe ya estaba vinculado a esa organización,
      // SQLite lo ignora silenciosamente en vez de lanzar un error que rompa la transacción de registro.
      const sql = `
        INSERT OR IGNORE INTO tenant_organizations (tenant_id, organization_id, granted_role)
        VALUES (?, ?, ?)
      `;
      this.db.prepare(sql).run(tenantId, organizationId, grantedRole);
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al vincular tenant con organización:", e);
      throw e;
    }
  }

  async getTenantById(tenantId: number): Promise<any | undefined> {
    try {
      // 🟢 Traemos todas las columnas (incluyendo plan_tier, name, tenant_type)
      const sql = `SELECT * FROM tenants WHERE id = ?`; // O 'tenant_id', según cómo se llame tu PK en la tabla tenants

      const tenant = this.db.prepare(sql).get(tenantId);

      return tenant; // Te devuelve el objeto completo { id, name, tenant_type, plan_tier } o undefined si no existe
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al buscar tenant por ID:", e);
      throw e;
    }
  }
  getMonthlyScanCount(tenantId: number): number {
    try {
      // 1. 🟢 Le metemos el alias 'AS total' para nombrar la columna resultante
      const sql = `
      SELECT COUNT(*) AS total 
      FROM scans 
      WHERE tenant_id = ? 
        AND strftime('%Y-%m', created_at) = strftime('%Y-%m', 'now')
    `;

      const result = this.db.prepare(sql).get(tenantId) as { total: number } | undefined;

      // 2. 🟢 Retornamos solo el número limpio. Si por alguna razón da undefined, devolvemos 0
      return result ? result.total : 0;
    } catch (e) {
      console.error("[REPOSITORY ERROR] Falló al contar escaneos mensuales:", e);
      throw e;
    }
  }
}
