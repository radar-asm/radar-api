import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";
import { PostgresDeltaRepository } from "../../src/delta/deltaRepositorio";
import { PostgresUserRepository } from "../../src/users/repository";

describe("organization-wide Delta summary repository", () => {
  let db: PostgresDatabase;
  let deltaRepository: PostgresDeltaRepository;
  let tenantId: number;
  let organizationId: number;
  let userId: number;
  let unauthorizedUserId: number;

  beforeEach(async () => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL es obligatorio para ejecutar los tests de PostgreSQL.");
    }

    db = new PostgresDatabase(connectionString);
    deltaRepository = new PostgresDeltaRepository(db);
    const userRepository = new PostgresUserRepository(db);

    const tenant = await db
      .prepare(
        "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, 'company_internal', 'premium') RETURNING id",
      )
      .get<{ id: number }>(`Delta summary ${crypto.randomUUID()}`);
    if (!tenant) throw new Error("No se pudo crear el tenant de prueba.");
    tenantId = tenant.id;

    const organization = await db
      .prepare(
        "INSERT INTO organizations (name, root_domain, verified) VALUES ($1, $2, 1) RETURNING id",
      )
      .get<{
        id: number;
      }>("Delta summary organization", `delta-summary-${crypto.randomUUID()}.example`);
    if (!organization) throw new Error("No se pudo crear la organización de prueba.");
    organizationId = organization.id;

    userId = Number(
      await userRepository.createNewUser({
        tenant_id: tenantId,
        email: `delta-summary-${crypto.randomUUID()}@example.test`,
        password_hash: "test-hash",
      }),
    );
    unauthorizedUserId = Number(
      await userRepository.createNewUser({
        tenant_id: tenantId,
        email: `delta-summary-denied-${crypto.randomUUID()}@example.test`,
        password_hash: "test-hash",
      }),
    );

    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'viewer')",
      )
      .run(tenantId, organizationId, userId);

    const completedScan = await db
      .prepare(
        "INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root) VALUES ($1, $2, $3, 'completed', $4) RETURNING id",
      )
      .get<{ id: number }>(tenantId, userId, organizationId, "example.com");
    const secondCompletedScan = await db
      .prepare(
        "INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root) VALUES ($1, $2, $3, 'completed', $4) RETURNING id",
      )
      .get<{ id: number }>(tenantId, userId, organizationId, "example.com");
    const runningScan = await db
      .prepare(
        "INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root) VALUES ($1, $2, $3, 'running', $4) RETURNING id",
      )
      .get<{ id: number }>(tenantId, userId, organizationId, "example.com");
    if (!completedScan || !secondCompletedScan || !runningScan) {
      throw new Error("No se pudieron crear los scans de prueba.");
    }

    await db
      .prepare(
        "INSERT INTO targets (scan_id, host, analysis_phase, analysis_state) VALUES ($1, $2, 3, 'complete')",
      )
      .run(completedScan.id, "api.example.com");
    await db
      .prepare(
        "INSERT INTO targets (scan_id, host, analysis_phase, analysis_state) VALUES ($1, $2, 2, 'complete')",
      )
      .run(secondCompletedScan.id, "web.example.com");
    await db
      .prepare(
        "INSERT INTO targets (scan_id, host, analysis_phase, analysis_state) VALUES ($1, $2, 3, 'complete')",
      )
      .run(runningScan.id, "running.example.com");

    const insertChange = db.prepare(
      "INSERT INTO scan_changes (scan_id, host, change_type, field_changed) VALUES ($1, $2, $3, $4)",
    );
    await insertChange.run(completedScan.id, "api.example.com", 1, null);
    await insertChange.run(completedScan.id, "api.example.com", 3, "ports");
    await insertChange.run(completedScan.id, "api.example.com", 3, "ports");
    await insertChange.run(secondCompletedScan.id, "web.example.com", 3, "title");
    await insertChange.run(runningScan.id, "running.example.com", 1, null);
  });

  afterEach(async () => {
    await db.close();
  });

  test("aggregates completed scans and semantic change categories for the organization", async () => {
    const summary = await deltaRepository.getInfrastructureSummary(
      organizationId,
      tenantId,
      userId,
      {
        period: "year",
        from: new Date("1900-01-01T00:00:00.000Z"),
        to: new Date("9999-01-01T00:00:00.000Z"),
      },
    );

    expect(summary).toEqual({
      totalScans: 2,
      phase3Scans: 1,
      totalChanges: 4,
      categories: [
        { category: "ports.changed", count: 2 },
        { category: "host.discovered", count: 1 },
        { category: "http_metadata.changed", count: 1 },
      ],
      selectedScanId: null,
    });
  });

  test("returns zero aggregates for an empty selected period", async () => {
    const summary = await deltaRepository.getInfrastructureSummary(
      organizationId,
      tenantId,
      userId,
      {
        period: "year",
        from: new Date("9998-01-01T00:00:00.000Z"),
        to: new Date("9999-01-01T00:00:00.000Z"),
      },
    );

    expect(summary).toEqual({
      totalScans: 0,
      phase3Scans: 0,
      totalChanges: 0,
      categories: [],
      selectedScanId: null,
    });
  });

  test("limits last_scan summaries to the latest completed scan", async () => {
    const summary = await deltaRepository.getInfrastructureSummary(
      organizationId,
      tenantId,
      userId,
      { period: "last_scan", from: null, to: null },
    );

    expect(summary).toMatchObject({
      totalScans: 1,
      phase3Scans: 0,
      totalChanges: 1,
      categories: [{ category: "http_metadata.changed", count: 1 }],
    });
    expect(summary?.selectedScanId).toBeGreaterThan(0);
  });

  test("does not return organization summaries without an active membership", async () => {
    const summary = await deltaRepository.getInfrastructureSummary(
      organizationId,
      tenantId,
      unauthorizedUserId,
      {
        period: "year",
        from: new Date("1900-01-01T00:00:00.000Z"),
        to: new Date("9999-01-01T00:00:00.000Z"),
      },
    );

    expect(summary).toBeNull();
  });
});
