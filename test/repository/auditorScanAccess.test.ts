import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";
import { PostgresScanRepository } from "../../src/scanner/repository";
import { PostgresUserRepository } from "../../src/users/repository";

describe("self-hosted organization auditor scan access", () => {
  let db: PostgresDatabase;
  let scanRepository: PostgresScanRepository;
  let tenantId: number;
  let auditorId: number;
  let creatorId: number;
  let organizationId: number;
  let otherOrganizationId: number;
  let latestScanId: number;
  let otherScanId: number;
  let targetId: number;

  beforeEach(async () => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString)
      throw new Error("DATABASE_URL es obligatorio para ejecutar los tests de PostgreSQL.");

    db = new PostgresDatabase(connectionString);
    scanRepository = new PostgresScanRepository(db);
    const userRepository = new PostgresUserRepository(db);

    const tenant = await db
      .prepare(
        "INSERT INTO tenants (name, tenant_type, plan_tier) VALUES ($1, 'company_internal', 'premium') RETURNING id",
      )
      .get<{ id: number }>(`Auditor access ${crypto.randomUUID()}`);
    if (!tenant) throw new Error("No se pudo crear el tenant de prueba.");
    tenantId = tenant.id;

    const organization = await db
      .prepare(
        "INSERT INTO organizations (name, root_domain, verified) VALUES ($1, $2, 1) RETURNING id",
      )
      .get<{ id: number }>("Audited organization", `audited-${crypto.randomUUID()}.example`);
    const otherOrganization = await db
      .prepare(
        "INSERT INTO organizations (name, root_domain, verified) VALUES ($1, $2, 1) RETURNING id",
      )
      .get<{ id: number }>("Unrelated organization", `unrelated-${crypto.randomUUID()}.example`);
    if (!organization || !otherOrganization)
      throw new Error("No se pudieron crear las organizaciones.");
    organizationId = organization.id;
    otherOrganizationId = otherOrganization.id;

    auditorId = Number(
      await userRepository.createNewUser({
        tenant_id: tenantId,
        email: `auditor-${crypto.randomUUID()}@example.test`,
        password_hash: "test-hash",
      }),
    );
    creatorId = Number(
      await userRepository.createNewUser({
        tenant_id: tenantId,
        email: `creator-${crypto.randomUUID()}@example.test`,
        password_hash: "test-hash",
      }),
    );

    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'external_auditor')",
      )
      .run(tenantId, organizationId, auditorId);
    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'banned')",
      )
      .run(tenantId, otherOrganizationId, auditorId);

    await db
      .prepare(
        "INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root, created_at) VALUES ($1, $2, $3, 'completed', $4, CURRENT_TIMESTAMP - INTERVAL '1 day')",
      )
      .run(tenantId, creatorId, organizationId, "audited.example");
    const latestScan = await db
      .prepare(
        "INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root, created_at) VALUES ($1, $2, $3, 'completed', $4, CURRENT_TIMESTAMP - INTERVAL '1 hour') RETURNING id",
      )
      .get<{ id: number }>(tenantId, creatorId, organizationId, "audited.example");
    const otherScan = await db
      .prepare(
        "INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root) VALUES ($1, $2, $3, 'completed', $4) RETURNING id",
      )
      .get<{ id: number }>(tenantId, creatorId, otherOrganizationId, "unrelated.example");
    if (!latestScan || !otherScan) throw new Error("No se pudieron crear los scans.");
    latestScanId = latestScan.id;
    otherScanId = otherScan.id;

    const target = await db
      .prepare("INSERT INTO targets (scan_id, host, ip) VALUES ($1, $2, $3) RETURNING id")
      .get<{ id: number }>(latestScanId, "app.audited.example", "203.0.113.10");
    if (!target) throw new Error("No se pudo crear el target de prueba.");
    targetId = target.id;
  });

  afterEach(async () => {
    await db.close();
  });

  test("allows auditors to read scans created by other users in their organization only", async () => {
    expect(await scanRepository.getAccessibleScanTenantId(latestScanId, tenantId, auditorId)).toBe(
      tenantId,
    );
    expect(
      await scanRepository.getAccessibleScanTenantId(otherScanId, tenantId, auditorId),
    ).toBeNull();
  });

  test("resolves the latest scan by organizationId and rejects organizations without auditor membership", async () => {
    const latest = await scanRepository.findLastScanByOrganizationId(
      organizationId,
      tenantId,
      auditorId,
    );
    expect(latest?.scanId).toBe(latestScanId);
    expect(
      await scanRepository.findLastScanByOrganizationId(otherOrganizationId, tenantId, auditorId),
    ).toBeNull();
  });

  test("returns only organizations where the user has an owner, auditor or viewer membership", async () => {
    const organizations = await scanRepository.getLatestCompletedOrganizationsForUser(
      tenantId,
      auditorId,
    );
    expect(organizations).toHaveLength(1);
    expect(organizations[0]?.organizationId).toBe(organizationId);
    expect(organizations[0]?.scanId).toBe(latestScanId);
  });

  test("allows host details and reports in the auditor's organization", async () => {
    expect((await scanRepository.getTargetBaseInfo(targetId, tenantId, auditorId))?.host).toBe(
      "app.audited.example",
    );
    expect(
      (await scanRepository.getScanReportData(latestScanId, tenantId, auditorId, tenantId))?.scan
        .id,
    ).toBe(latestScanId);
    expect(
      await scanRepository.getScanReportData(otherScanId, tenantId, auditorId, tenantId),
    ).toBeNull();
  });

  test("does not expose target details in an organization where the user is banned", async () => {
    const otherTarget = await db
      .prepare("INSERT INTO targets (scan_id, host, ip) VALUES ($1, $2, $3) RETURNING id")
      .get<{ id: number }>(otherScanId, "app.unrelated.example", "203.0.113.11");
    if (!otherTarget) throw new Error("No se pudo crear el target secundario.");
    expect(await scanRepository.getTargetBaseInfo(otherTarget.id, tenantId, auditorId)).toBeNull();
  });

  test("allows viewers to read scans and host details in their organization", async () => {
    const viewerId = Number(
      await new PostgresUserRepository(db).createNewUser({
        tenant_id: tenantId,
        email: `viewer-${crypto.randomUUID()}@example.test`,
        password_hash: "test-hash",
      }),
    );
    await db
      .prepare(
        "INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) VALUES ($1, $2, $3, 'viewer')",
      )
      .run(tenantId, organizationId, viewerId);

    expect(await scanRepository.getAccessibleScanTenantId(latestScanId, tenantId, viewerId)).toBe(
      tenantId,
    );
    expect(
      (await scanRepository.findLastScanByOrganizationId(organizationId, tenantId, viewerId))
        ?.scanId,
    ).toBe(latestScanId);
    expect((await scanRepository.getTargetBaseInfo(targetId, tenantId, viewerId))?.host).toBe(
      "app.audited.example",
    );
    expect(
      await scanRepository.getAccessibleScanTenantId(otherScanId, tenantId, viewerId),
    ).toBeNull();
  });

  test("retains target-based dashboard lookup for auditors", async () => {
    const latest = await scanRepository.findLastScanByTarget(
      "audited.example",
      tenantId,
      auditorId,
    );
    expect(latest?.scanId).toBe(latestScanId);
  });
});
