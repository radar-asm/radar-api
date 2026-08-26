import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import {SQLiteUserRepository} from "../../src/users/repository"

describe("SQLiteUserRepository - Security & Privilege Escalation Audit", () => {
  let db: Database;
  let userRepo: SQLiteUserRepository;

  beforeEach(() => {
    db = new Database(":memory:");

    db.run(`
      CREATE TABLE tenants (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        tenant_type TEXT,
        plan_tier TEXT
      );

      CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id INTEGER,
        email TEXT UNIQUE,
        password_hash TEXT,
        role TEXT DEFAULT 'user',
        status TEXT DEFAULT 'active'
      );

      CREATE TABLE organizations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        root_domain TEXT,
        verified INTEGER DEFAULT 0
      );

      CREATE TABLE tenant_organizations (
        tenant_id INTEGER,
        organization_id INTEGER,
        user_id INTEGER,
        granted_role TEXT,
        PRIMARY KEY (tenant_id, user_id, organization_id)
      );
    `);

    userRepo = new SQLiteUserRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  test("Debe normalizar los emails (trim + lowercase) de forma consistente en creación y búsqueda", async () => {
    db.run("INSERT INTO tenants (id, name) VALUES (1, 'Tenant A')");

    // Registro con espacios y mayúsculas
    await userRepo.createNewUser({
      tenant_id: 1,
      email: "  Admin.Security@Company.COM  ",
      password_hash: "hashed_pass",
    });

    // Búsqueda limpia
    const foundUser = await userRepo.findUserByEmail("admin.security@company.com");
    expect(foundUser).toBeDefined();
    expect(foundUser?.email).toBe("admin.security@company.com");
  });

  test("`getUserSessionData` NO debe filtrar organizaciones pertenecientes a otros usuarios del mismo Tenant", async () => {
    db.run("INSERT INTO tenants (id, name, tenant_type, plan_tier) VALUES (1, 'Corp', 'company_internal', 'free')");
    db.run("INSERT INTO organizations (id, name, root_domain) VALUES (10, 'Org User 1', 'u1.com'), (20, 'Org User 2', 'u2.com')");

    const u1Id = Number(await userRepo.createNewUser({ tenant_id: 1, email: "u1@corp.com", password_hash: "hash" }));
    const u2Id = Number(await userRepo.createNewUser({ tenant_id: 1, email: "u2@corp.com", password_hash: "hash" }));

    // Vincular Org 10 a Usuario 1, y Org 20 a Usuario 2 dentro del Mismo Tenant 1
    db.run("INSERT INTO tenant_organizations VALUES (1, 10, ?, 'internal_owner')", [u1Id]);
    db.run("INSERT INTO tenant_organizations VALUES (1, 20, ?, 'viewer')", [u2Id]);

    // La sesión del Usuario 1 SOLO debe contener la Org 10
    const sessionU1 = await userRepo.getUserSessionData(u1Id);
    expect(sessionU1?.associatedDomains).toHaveLength(1);
    expect(sessionU1?.associatedDomains[0].organization_id).toBe(10);
  });
});