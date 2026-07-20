// src/infra/repositories/SQLiteOrganizationRepository.ts
import { Database } from "bun:sqlite";

export class SQLiteOrganizationRepository {
  constructor(private db: Database) {}

  // Buscar una organización por su dominio (ej: mercadolibre.com)
  async findByDomain(domain: string) {
    const sql = `SELECT id, name, root_domain as rootDomain, verified FROM organizations WHERE root_domain = ?`;
    return this.db.query(sql).get(domain);
  }

  // Crear la organización si es nueva
  async create(name: string, domain: string,token:string): Promise<number | bigint> {
    const sql = `INSERT INTO organizations (name, root_domain,verification_token) VALUES (?, ?,?)`;
    const result = this.db.prepare(sql).run(name, domain,token);
    return result.lastInsertRowid;
  }

  // El método inteligente: Buscar o Crear (Para usar en tu controlador de escaneos)
  async findOrCreate(domain: string): Promise<number> {
    const existing = (await this.findByDomain(domain)) as { id: number } | undefined;
    if (existing) {
      return existing.id;
    }
    // Si es nueva, usamos el nombre del dominio como nombre temporal de la org
    const newId = await this.create(domain, domain,"radar-challenge");
    return Number(newId);
  }
}
