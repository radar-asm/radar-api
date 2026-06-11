import { Database } from "bun:sqlite";
import { closedSchemaTables } from "../../infra/schema";

export class SQLiteUserRepository {
  constructor(private db: Database) {}

  async createNewUser({
    tenant_id,
    email,
    password_hash,
    role,
    status,
  }: {
    tenant_id: number;
    email: string;
    password_hash: string;
    role: string;
    status: string;
  }): Promise<number | bigint> {
    try {
      const sql = `INSERT INTO users
  (tenant_id,
   email ,
   password_hash,
   role,
   status
  ) VALUES (?,?,?,?,?)`;

      const user_id = this.db.prepare(sql).run(tenant_id, email, password_hash, role, status);

      return user_id.lastInsertRowid;
    } catch (e) {
      /* handle error */
      console.error(e);

      throw e;
    }
  }
}
