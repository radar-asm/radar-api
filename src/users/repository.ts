import { Database } from "bun:sqlite";

// Definimos una interfaz básica para tipar lo que devuelve la base de datos
export interface UserRow {
  id: number;
  tenant_id: number;
  email: string;
  password_hash: string;
  role: string;
  status: string;
}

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
}
