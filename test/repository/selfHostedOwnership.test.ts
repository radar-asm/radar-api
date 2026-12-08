import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";
import { PostgresOrganizationRepository } from "../../src/organizations/repository";
import { PostgresTenantRepository } from "../../src/tenants/repository";
import { PostgresUserRepository } from "../../src/users/repository";

describe("self-hosted tenant and organization ownership", () => {
  let db: PostgresDatabase;
  let tenantRepo: PostgresTenantRepository;
  let organizationRepo: PostgresOrganizationRepository;
  let userRepo: PostgresUserRepository;

  beforeEach(() => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL es obligatorio para ejecutar los tests de PostgreSQL.");
    }

    db = new PostgresDatabase(connectionString);
    tenantRepo = new PostgresTenantRepository(db);
    organizationRepo = new PostgresOrganizationRepository(db);
    userRepo = new PostgresUserRepository(db);
  });

  afterEach(async () => {
    await db.close();
  });

  test("concurrent first registrations reuse one Premium tenant", async () => {
    const tenantName = `Self-host test ${crypto.randomUUID()}`;
    const tenantIds = await Promise.all([
      db.transaction(() => tenantRepo.getOrCreateSelfHostedTenant(tenantName)),
      db.transaction(() => tenantRepo.getOrCreateSelfHostedTenant(tenantName)),
    ]);

    expect(tenantIds[0]).toBe(tenantIds[1]);

    const tenant = await db
      .prepare("SELECT plan_tier, tenant_type FROM tenants WHERE id = $1")
      .get<{ plan_tier: string; tenant_type: string }>(tenantIds[0]);

    expect(tenant?.plan_tier).toBe("premium");
    expect(tenant?.tenant_type).toBe("company_internal");
  });


  test("new organization creation does not generate a verification token", async () => {
    const domain = `tokenless-${crypto.randomUUID()}.example`;
    try {
      const organizationId = await organizationRepo.findOrCreate(domain);
      const organization = await organizationRepo.findByDomain(domain);

      expect(organization?.id).toBe(organizationId);
      expect(organization?.verified).toBe(0);
      expect(organization?.verification_token).toBeNull();
    } finally {
      await db.prepare("DELETE FROM organizations WHERE root_domain = $1").run(domain);
    }
  });

  test("concurrent organization claims grant exactly one internal_owner", async () => {
    const tenant = await db
      .prepare(
        "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, 'company_internal', 'premium') RETURNING id",
      )
      .get<{ id: number }>(`Owner claim test ${crypto.randomUUID()}`);
    if (!tenant) throw new Error("No se pudo crear el tenant de prueba.");

    const domain = `claim-${crypto.randomUUID()}.example`;
    const organization = await db
      .prepare(
        "INSERT INTO organizations (name, root_domain, verified) VALUES ($1, $2, 0) RETURNING id",
      )
      .get<{ id: number }>(domain, domain);
    if (!organization) throw new Error("No se pudo crear la organización de prueba.");

    const userIds = await Promise.all(
      [1, 2].map((index) =>
        userRepo.createNewUser({
          tenant_id: tenant.id,
          email: `owner-${index}-${crypto.randomUUID()}@example.test`,
          password_hash: "test-hash",
        }),
      ),
    );

    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'viewer'), ($1, $2, $4, 'viewer')",
      )
      .run(tenant.id, organization.id, Number(userIds[0]), Number(userIds[1]));

    const claims = await Promise.all(
      userIds.map((userId) => organizationRepo.claimOwnership(domain, tenant.id, Number(userId))),
    );

    expect(claims.filter(Boolean)).toHaveLength(1);

    const owners = await db
      .prepare(
        "SELECT COUNT(*)::int AS count FROM tenant_organizations WHERE organization_id = $1 AND granted_role = 'internal_owner'",
      )
      .get<{ count: number }>(organization.id);
    expect(owners?.count).toBe(1);

    const verified = await db
      .prepare("SELECT verified FROM organizations WHERE id = $1")
      .get<{ verified: number }>(organization.id);
    expect(verified?.verified).toBe(1);

    const statuses = await db
      .prepare("SELECT status FROM users WHERE id IN ($1, $2)")
      .all<{ status: string }>(Number(userIds[0]), Number(userIds[1]));
    expect(statuses.every((user) => user.status === "active")).toBe(true);

    const nonOwnerId = Number(userIds[claims[0] ? 1 : 0]);
    const promoted = await organizationRepo.updateMemberRole(
      tenant.id,
      organization.id,
      nonOwnerId,
      "internal_owner",
    );
    expect(promoted).toBe(false);
  });
});
