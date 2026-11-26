import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";
import { PostgresUserRepository } from "../../src/users/repository";

describe("PostgresUserRepository - Security & Privilege Escalation Audit", () => {
  let db: PostgresDatabase;
  let userRepo: PostgresUserRepository;

  beforeEach(() => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL es obligatorio para ejecutar los tests de PostgreSQL.");
    }

    db = new PostgresDatabase(connectionString);
    userRepo = new PostgresUserRepository(db);
  });

  afterEach(async () => {
    await db.close();
  });

  test("Debe normalizar los emails (trim + lowercase) de forma consistente en creación y búsqueda", async () => {
    const tenant = await db
      .prepare("INSERT INTO tenants (name) VALUES ($1) RETURNING id")
      .get<{ id: number }>(`User repository test ${crypto.randomUUID()}`);
    if (!tenant) throw new Error("No se pudo crear el tenant de prueba.");

    // Registro con espacios y mayúsculas
    await userRepo.createNewUser({
      tenant_id: tenant.id,
      email: `  Admin.Security+${crypto.randomUUID()}@Company.COM  `,
      password_hash: "hashed_pass",
    });

    // Búsqueda limpia
    const createdEmail = await db
      .prepare("SELECT email FROM users WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1")
      .get<{ email: string }>(tenant.id);
    if (!createdEmail) throw new Error("No se pudo recuperar el email de prueba.");

    const foundUser = await userRepo.findUserByEmail(createdEmail.email);
    expect(foundUser).toBeDefined();
    expect(foundUser?.email).toBe(createdEmail.email);
    expect(foundUser?.email).toBe(createdEmail.email.trim().toLowerCase());
  });

  test("`getUserSessionData` NO debe filtrar organizaciones pertenecientes a otros usuarios del mismo Tenant", async () => {
    const tenant = await db
      .prepare(
        "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, 'company_internal', 'free') RETURNING id",
      )
      .get<{ id: number }>(`Session isolation test ${crypto.randomUUID()}`);
    if (!tenant) throw new Error("No se pudo crear el tenant de prueba.");

    const organizations = await db
      .prepare(
        `
      INSERT INTO organizations (name, root_domain)
      VALUES ($1, $2), ($3, $4)
      RETURNING id, root_domain
    `,
      )
      .all<{ id: number; root_domain: string }>(
        "Org User 1",
        `u1-${crypto.randomUUID()}.com`,
        "Org User 2",
        `u2-${crypto.randomUUID()}.com`,
      );
    const org1 = organizations.find((org) => org.root_domain.startsWith("u1-"));
    const org2 = organizations.find((org) => org.root_domain.startsWith("u2-"));
    if (!org1 || !org2) throw new Error("No se pudieron crear las organizaciones de prueba.");

    const u1Id = Number(
      await userRepo.createNewUser({
        tenant_id: tenant.id,
        email: `u1-${crypto.randomUUID()}@corp.com`,
        password_hash: "hash",
      }),
    );
    const u2Id = Number(
      await userRepo.createNewUser({
        tenant_id: tenant.id,
        email: `u2-${crypto.randomUUID()}@corp.com`,
        password_hash: "hash",
      }),
    );

    // Vincular Org 1 a Usuario 1, y Org 2 a Usuario 2 dentro del mismo Tenant
    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'internal_owner')",
      )
      .run(tenant.id, org1.id, u1Id);
    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'viewer')",
      )
      .run(tenant.id, org2.id, u2Id);

    // La sesión del Usuario 1 SOLO debe contener la Org 1
    const sessionU1 = await userRepo.getUserSessionData(u1Id);
    expect(sessionU1?.associatedDomains).toHaveLength(1);
    expect(sessionU1?.associatedDomains[0].organization_id).toBe(org1.id);
  });
});
