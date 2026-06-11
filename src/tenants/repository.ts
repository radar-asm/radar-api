import { Database } from "bun:sqlite";

export class SQLiteTenantRepository {
  constructor(private db: Database) {}
  async createTenant({
    name,
    plan_tier,
    stripe_customer_id,
  }: {
    name: string;
    plan_tier: "free" | "pro";
    stripe_customer_id: number;
  }): Promise<number | bigint> {
    try {
      const sql = `INSERT INTO tenants(name,plan_tier,stripe_customer_id) VALUES (?,?,?)`;

      const tenant_id = this.db.prepare(sql).run(name, plan_tier, stripe_customer_id);

      return tenant_id.lastInsertRowid;
    } catch (e) {
      /* handle error */
      console.error(e);
      throw e;
    }
  }
}
