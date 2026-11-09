// import { describe, test, expect } from "bun:test";
// import { Database } from "bun:sqlite";
// import { TenantService } from "../../src/tenants/service";
// class MockTenantRepository {
//   constructor(
//     private tenant: { id: number; plan_tier: string } | undefined,
//     private scanCount: number,
//   ) { }

//   async getTenantById(): Promise<{ id: number; plan_tier: string } | undefined> {
//     return this.tenant;
//   }

//   getMonthlyScanCount(): number {
//     return this.scanCount;
//   }
// }

// class MutableTenantRepository {
//   constructor(public tenant: { id: number; plan_tier: string }, private scanCount: number) { }

//   async getTenantById(): Promise<{ id: number; plan_tier: string }> {
//     return this.tenant;
//   }

//   getMonthlyScanCount(): number {
//     return this.scanCount;
//   }
// }

// class IncrementingTenantRepository {
//   public tenant = { id: 1, plan_tier: "free" };
//   private nextCount = 2;

//   async getTenantById(): Promise<{ id: number; plan_tier: string }> {
//     return this.tenant;
//   }

//   getMonthlyScanCount(): number {
//     return this.nextCount++;
//   }
// }

// function formatSQLiteDate(date: Date): string {
//   return date.toISOString().replace("T", " ").replace("Z", "");
// }

// function createSchema(db: Database): void {
//   db.exec(`
//     CREATE TABLE tenants (
//       id INTEGER PRIMARY KEY AUTOINCREMENT,
//       name TEXT NOT NULL,
//       plan_tier TEXT DEFAULT 'free',
//       stripe_customer_id TEXT,
//       tenant_type TEXT DEFAULT 'company_internal',
//       created_at DATETIME DEFAULT CURRENT_TIMESTAMP
//     );

//     CREATE TABLE scans (
//       id INTEGER PRIMARY KEY AUTOINCREMENT,
//       tenant_id INTEGER NOT NULL,
//       organization_id INTEGER,
//       status TEXT DEFAULT 'running',
//       target_root TEXT NOT NULL,
//       deletedAt TEXT,
//       created_at DATETIME DEFAULT CURRENT_TIMESTAMP
//     );
//   `);
// }

// describe("TenantService.hasScanQuota", () => {
//   test("free tenant with 0 scans → allowed", async () => {
//     const repo = new MockTenantRepository({ id: 1, plan_tier: "free" }, 0) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const result = await service.hasScanQuota(1);

//     expect(result).toEqual({ allowed: true, current: 0, max: 3 });
//   });

//   test("free tenant with 2 scans → still allowed", async () => {
//     const repo = new MockTenantRepository({ id: 1, plan_tier: "free" }, 2) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const result = await service.hasScanQuota(1);

//     expect(result).toEqual({ allowed: true, current: 2, max: 3 });
//   });

//   test("free tenant with 3 scans → blocked", async () => {
//     const repo = new MockTenantRepository({ id: 1, plan_tier: "free" }, 3) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const result = await service.hasScanQuota(1);

//     expect(result).toEqual({ allowed: false, current: 3, max: 3 });
//   });

//   test("free tenant with >3 scans → blocked", async () => {
//     const repo = new MockTenantRepository({ id: 1, plan_tier: "free" }, 4) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const result = await service.hasScanQuota(1);

//     expect(result).toEqual({ allowed: false, current: 4, max: 3 });
//   });

//   test("premium tenant with scans → always allowed", async () => {
//     const repo = new MockTenantRepository({ id: 1, plan_tier: "premium" }, 5) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const result = await service.hasScanQuota(1);

//     expect(result).toEqual({ allowed: true, current: 5, max: Infinity });
//   });

//   test("missing tenant → error", async () => {
//     const repo = new MockTenantRepository(undefined, 0) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     await expect(service.hasScanQuota(1)).rejects.toThrow("Tenant no encontrado");
//   });

//   test("free tenant blocked at 3 scans upgrades to premium and immediately allowed", async () => {
//     const repo = new MutableTenantRepository({ id: 1, plan_tier: "free" }, 3) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const initial = await service.hasScanQuota(1);
//     expect(initial.allowed).toBe(false);
//     expect(initial.max).toBe(3);

//     (repo as unknown as MutableTenantRepository).tenant.plan_tier = "premium";
//     const afterUpgrade = await service.hasScanQuota(1);

//     expect(afterUpgrade.allowed).toBe(true);
//     expect(afterUpgrade.max).toBe(Infinity);
//   });

//   test("premium tenant with 10 scans downgrades to free and is blocked immediately", async () => {
//     const repo = new MutableTenantRepository({ id: 1, plan_tier: "premium" }, 10) as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const initial = await service.hasScanQuota(1);
//     expect(initial.allowed).toBe(true);
//     expect(initial.max).toBe(Infinity);

//     (repo as unknown as MutableTenantRepository).tenant.plan_tier = "free";
//     const afterDowngrade = await service.hasScanQuota(1);

//     expect(afterDowngrade.allowed).toBe(false);
//     expect(afterDowngrade.max).toBe(3);
//   });

//   test("race condition simulation: only one of three concurrent free-tenant checks succeeds", async () => {
//     const repo = new IncrementingTenantRepository() as unknown as SQLiteTenantRepository;
//     const service = new TenantService(repo);

//     const results = await Promise.all([
//       service.hasScanQuota(1),
//       service.hasScanQuota(1),
//       service.hasScanQuota(1),
//     ]);

//     expect(results.map((result) => result.allowed)).toEqual([true, false, false]);
//     expect(results.filter((result) => result.allowed)).toHaveLength(1);
//   });
// });

// describe("SQLiteTenantRepository.getMonthlyScanCount", () => {
//   test("counts only this month's scans for a tenant", async () => {
//     const db = new Database(":memory:");

//     createSchema(db);

//     const repo = new SQLiteTenantRepository(db);
//     const tenantId = await repo.createTenant({ name: "Test Tenant", tenantType: "company_internal" });

//     const insert = db.prepare("INSERT INTO scans (tenant_id, organization_id, target_root, created_at) VALUES (?, ?, ?, ?)");
//     insert.run(tenantId, 1, "current-month.com", new Date().toISOString());
//     insert.run(tenantId, 1, "current-month-2.com", new Date().toISOString());
//     insert.run(tenantId, 1, "current-month-3.com", new Date().toISOString());
//     insert.run(tenantId, 1, "old-month.com", "2000-01-01 00:00:00");

//     const count =await repo.getMonthlyScanCount(tenantId);

//     expect(count).toBe(3);
//   });

//   test("boundary month transitions count end-of-month scan but not next-month scan", async () => {
//     const db = new Database(":memory:");
//     createSchema(db);

//     const repo = new SQLiteTenantRepository(db);
//     const tenantId = await repo.createTenant({ name: "Boundary Tenant", tenantType: "company_internal" });

//     const now = new Date();
//     const year = now.getUTCFullYear();
//     const month = now.getUTCMonth();
//     const endOfMonth = new Date(Date.UTC(year, month + 1, 0, 23, 59, 59));
//     const firstOfNextMonth = new Date(Date.UTC(year, month + 1, 1, 0, 0, 0));
//     const sameMonthLastYear = new Date(Date.UTC(year - 1, month, 15, 12, 0, 0));

//     const insert = db.prepare("INSERT INTO scans (tenant_id, organization_id, target_root, created_at) VALUES (?, ?, ?, ?)");
//     insert.run(tenantId, 1, "current-month-end.com", formatSQLiteDate(endOfMonth));
//     insert.run(tenantId, 1, "next-month-start.com", formatSQLiteDate(firstOfNextMonth));
//     insert.run(tenantId, 1, "last-year-same-month.com", formatSQLiteDate(sameMonthLastYear));

//     const count =await repo.getMonthlyScanCount(tenantId);

//     expect(count).toBe(1);
//   });

//   test("soft-deleted scans still count and tenant isolation is enforced", async () => {
//     const db = new Database(":memory:");
//     createSchema(db);

//     const repo = new SQLiteTenantRepository(db);
//     const tenantA = await repo.createTenant({ name: "Tenant A", tenantType: "company_internal" });
//     const tenantB = await repo.createTenant({ name: "Tenant B", tenantType: "company_internal" });

//     const insert = db.prepare(
//       "INSERT INTO scans (tenant_id, organization_id, target_root, deletedAt, created_at) VALUES (?, ?, ?, ?, ?)",
//     );

//     insert.run(tenantA, 1, "a-trashed-scan.com", formatSQLiteDate(new Date()), formatSQLiteDate(new Date()));
//     insert.run(tenantB, 1, "b-scan.com", null, formatSQLiteDate(new Date()));

//     const countA = await repo.getMonthlyScanCount(tenantA);
//     const countB = await repo.getMonthlyScanCount(tenantB);

//     expect(countA).toBe(1);
//     expect(countB).toBe(1);
//   });
// });
