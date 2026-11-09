
// import { describe, test, expect, beforeEach, afterEach } from "bun:test";
// import { Database } from "bun:sqlite";
// import {SQLiteTenantRepository} from "../../src/tenants/repository"


// describe("SQLiteTenantRepository - Vulnerability & Logic Audit", () => {
//   let db: Database;
//   let repo: SQLiteTenantRepository;

//   beforeEach(() => {
//     db = new Database(":memory:");

//     db.run(`
//       CREATE TABLE tenants (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         name TEXT,
//         tenant_type TEXT,
//         plan_tier TEXT DEFAULT 'free',
//         stripe_customer_id TEXT,
//         created_at DATETIME DEFAULT CURRENT_TIMESTAMP
//       );

//       CREATE TABLE tenant_organizations (
//         tenant_id INTEGER,
//         organization_id INTEGER,
//         user_id INTEGER,
//         granted_role TEXT,
//         PRIMARY KEY(tenant_id, organization_id, user_id)
//       );

//       CREATE TABLE organizations (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         name TEXT,
//         root_domain TEXT,
//         verified INTEGER DEFAULT 0
//       );

//       CREATE TABLE scans (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         tenant_id INTEGER,
//         organization_id INTEGER,
//         created_at DATETIME DEFAULT CURRENT_TIMESTAMP
//       );
//     `);

//     repo = new SQLiteTenantRepository(db);
//   });

//   afterEach(() => {
//     db.close();
//   });

//   test("Inmune a SQL Injection en campos de nombre y tipo de tenant", async () => {
//     const maliciousName = "'; DROP TABLE tenants; --";
//     const tenantId = await repo.createTenant({
//       name: maliciousName,
//       tenantType: "company_internal",
//     });

//     const tenant = await repo.getTenantById(tenantId);
//     expect(tenant).toBeDefined();
//     expect(tenant?.name).toBe(maliciousName);

//     const count = db.prepare("SELECT COUNT(*) as c FROM tenants").get() as { c: number };
//     expect(count.c).toBe(1);
//   });

//   test("Mapea correctamente parámetros en orden para getUserOrganizations", async () => {
//     const tenantId = await repo.createTenant({ name: "Corp", tenantType: "company_internal" });
    
//     db.run("INSERT INTO organizations (id, name, root_domain, verified) VALUES (10, 'Target Org', 'target.com', 1)");
//     await repo.linkOrganization(tenantId, 10, 99, "external_auditor");

//     db.run("INSERT INTO scans (tenant_id, organization_id) VALUES (?, ?)", [tenantId, 10]);

//     const orgs = await repo.getUserOrganizations(tenantId, 99);
    
//     expect(orgs.length).toBe(1);
//     expect(orgs[0].organization_id).toBe(10);
//     expect(orgs[0].last_scan_id).toBe(1);
//     expect(orgs[0].granted_role).toBe("external_auditor");
//   });
// });