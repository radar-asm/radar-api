// import { describe, test, expect } from "bun:test";
// import { Database } from "bun:sqlite";
// import { closedSchemaTables } from "../../infra/schema";
// import { SQLiteOrganizationRepository } from "../../src/organizations/repository";
// import { SQLiteTenantRepository } from "../../src/tenants/repository";

// type OrgMember = {
//   userId: number;
//   email: string;
//   password_hash: string;
//   role: string;
//   status: string;
// };

// type TenantRow = {
//   id: number;
//   name: string;
//   plan_tier: string;
//   stripe_customer_id: string | null;
//   tenant_type: string;
//   created_at: string;
// };

// function createDatabase(): Database {
//   const db = new Database(":memory:");
//   db.exec("PRAGMA foreign_keys = ON;");
//   db.exec(closedSchemaTables);
//   return db;
// }

// function formatDate(date: Date): string {
//   return date.toISOString().replace("T", " ").replace("Z", "");
// }

// describe("SQLiteOrganizationRepository integration", () => {
//   test("findOrCreate creates a new org and returns same id for duplicate domain", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);

//     const firstId = Number(await repo.findOrCreate("example.com"));
//     const secondId = Number(await repo.findOrCreate("example.com"));

//     expect(firstId).toBeGreaterThan(0);
//     expect(secondId).toBe(firstId);

//     const fetched = await repo.findByDomain("example.com");
//     expect(fetched).not.toBeNull();
//     expect(fetched?.id).toBe(firstId);
//     expect(fetched?.rootDomain).toBe("example.com");
//   });

//   test("linkTenant inserts tenant membership and isTenantOwner validates pair", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);

//     const tenant = db.prepare("INSERT INTO tenants (name) VALUES (?)").run("Tenant Alpha");
//     const tenantId = Number(tenant.lastInsertRowid);
//     const userResult = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "owner@tenantalpha.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const userId = Number(userResult.lastInsertRowid);
//     const orgId = Number(await repo.findOrCreate("tenant-alpha.com"));

//     await repo.linkTenant(tenantId, orgId, userId, "internal_owner");

//     expect(await repo.isTenantOwner(tenantId, orgId)).toBe(true);
//     expect(await repo.isTenantOwner(tenantId + 1, orgId)).toBe(false);
//   });

//   test("addMember stores the tenant organization row and getMemberRole returns expected result", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);

//     const tenant = db.prepare("INSERT INTO tenants (name) VALUES (?)").run("Tenant B");
//     const tenantId = Number(tenant.lastInsertRowid);
//     const userA = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "owner@tenantb.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const inviter = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "inviter@tenantb.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const userId = Number(userA.lastInsertRowid);
//     const inviterId = Number(inviter.lastInsertRowid);
//     const orgId = Number(await repo.findOrCreate("tenant-b.com"));

//     const added = await repo.addMember(tenantId, orgId, userId, "viewer", inviterId);
//     expect(added).toBe(true);

//     const memberRole = await repo.getMemberRole(userId, orgId);
//     expect(memberRole).not.toBeNull();
//     expect(memberRole?.grantedRole).toBe("viewer");
//     expect(memberRole?.orgDomain).toBe("tenant-b.com");
//     expect(memberRole?.organizationId).toBe(orgId);

//     const members = await repo.getAllMembersByOrgId(orgId, tenantId);
//     expect(members).toHaveLength(1);
//     expect(members[0].email).toBe("owner@tenantb.com");
//     expect(members[0].grantedRole).toBe("viewer");
//     expect(members[0].invitedByEmail).toBe("inviter@tenantb.com");
//   });

//   test("updateMemberRole changes the role and returns false for missing membership", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);

//     const tenant = db.prepare("INSERT INTO tenants (name) VALUES (?)").run("Tenant C");
//     const tenantId = Number(tenant.lastInsertRowid);
//     const orgId = Number(await repo.findOrCreate("tenant-c.com"));
//     const userA = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "member@tenantc.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const userId = Number(userA.lastInsertRowid);

//     const before = await repo.updateMemberRole(tenantId, orgId, userId, "external_auditor");
//     expect(before).toBe(false);

//     await repo.addMember(tenantId, orgId, userId, "viewer", userId);
//     const after = await repo.updateMemberRole(tenantId, orgId, userId, "external_auditor");
//     expect(after).toBe(true);

//     const memberRole = await repo.getMemberRole(userId, orgId);
//     expect(memberRole?.grantedRole).toBe("external_auditor");
//   });

//   test("invitations lifecycle behaves correctly and non-existent tokens are handled", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);
//     const tenantId = Number(db.prepare("INSERT INTO tenants (name) VALUES (?)").run("Tenant D").lastInsertRowid);
//     const orgId = Number(await repo.findOrCreate("tenant-d.com"));

//     const inviterResult = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "inviter@tenantd.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const inviterId = Number(inviterResult.lastInsertRowid);

//     const inviteId = await repo.createInvitation(
//       tenantId,
//       orgId,
//       "invitee@tenantd.com",
//       "inv-token-1",
//       "viewer",
//       inviterId,
//       new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
//     );
//     expect(inviteId).toBeGreaterThan(0);

//     const invite = await repo.findInvitationByToken("inv-token-1");
//     expect(invite).not.toBeNull();
//     expect(invite.email).toBe("invitee@tenantd.com");
//     expect(invite.status).toBe("PENDING");

//     const pending = await repo.findPendingInvitations(tenantId, orgId);
//     expect(pending).toHaveLength(1);

//     const acceptorResult = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "acceptor@tenantd.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const acceptorId = Number(acceptorResult.lastInsertRowid);

//     const accepted = await repo.markInvitationAccepted(inviteId, acceptorId);
//     expect(accepted).toBe(true);
//     expect((await repo.findInvitationByToken("inv-token-1")).status).toBe("ACCEPTED");

//     const rejected = await repo.markInvitationRejected(inviteId);
//     expect(rejected).toBe(false);

//     const revoked = await repo.revokeInvitation(inviteId);
//     expect(revoked).toBe(false);

//     expect(await repo.findInvitationByToken("missing-token")).toBeNull();
//   });

//   test("markAsVerified toggles organization verified state", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);
//     const orgId = Number(await repo.findOrCreate("tenant-e.com"));

//     let org = await repo.findByDomain("tenant-e.com");
//     expect(org?.verified).toBe(0);

//     await repo.markAsVerified(orgId);
//     org = await repo.findByDomain("tenant-e.com");
//     expect(org?.verified).toBe(1);
//   });

//   test("deleting an organization cascades tenant_organizations and invitations", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);
//     const tenantId = Number(db.prepare("INSERT INTO tenants (name) VALUES (?)").run("Tenant F").lastInsertRowid);
//     const userId = Number(db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "owner@tenantf.com",
//       "hash",
//       "user",
//       "active",
//     ).lastInsertRowid);
//     const orgId = Number(await repo.findOrCreate("tenant-f.com"));

//     await repo.linkTenant(tenantId, orgId, userId, "internal_owner");
//     await repo.createInvitation(tenantId, orgId, "invitee@tenantf.com", "inv-token-2", "viewer", userId, null);

//     const beforeMemberCount = db.prepare("SELECT COUNT(*) AS count FROM tenant_organizations WHERE organization_id = ?").get(orgId).count;
//     const beforeInviteCount = db.prepare("SELECT COUNT(*) AS count FROM invitations WHERE organization_id = ?").get(orgId).count;
//     expect(beforeMemberCount).toBe(1);
//     expect(beforeInviteCount).toBe(1);

//     db.prepare("DELETE FROM organizations WHERE id = ?").run(orgId);

//     const afterMemberCount = db.prepare("SELECT COUNT(*) AS count FROM tenant_organizations WHERE organization_id = ?").get(orgId).count;
//     const afterInviteCount = db.prepare("SELECT COUNT(*) AS count FROM invitations WHERE organization_id = ?").get(orgId).count;
//     expect(afterMemberCount).toBe(0);
//     expect(afterInviteCount).toBe(0);
//   });
// });

// describe("SQLiteTenantRepository integration", () => {
//   test("createTenant and getTenantById return a tenant row", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteTenantRepository(db);

//     const tenantId = await repo.createTenant({ name: "Tenant G", tenantType: "company_internal" });
//     expect(tenantId).toBeGreaterThan(0);

//     const tenant = await repo.getTenantById(tenantId);
//     expect(tenant).toBeDefined();
//     expect(tenant?.name).toBe("Tenant G");
//     expect(tenant?.plan_tier).toBe("free");
//   });

//   test("getTenantById returns undefined for non-existent tenant", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteTenantRepository(db);

//     const tenant = await repo.getTenantById(9999);
//     expect(tenant).toBeUndefined();
//   });

//   test("linkOrganization records a tenant-organization relationship", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteTenantRepository(db);

//     const tenantId = await repo.createTenant({ name: "Tenant H", tenantType: "company_internal" });
//     const userResult = db.prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)").run(
//       tenantId,
//       "owner@tenanth.com",
//       "hash",
//       "user",
//       "active",
//     );
//     const userId = Number(userResult.lastInsertRowid);
//     const orgId = Number(db.prepare("INSERT INTO organizations (name, root_domain) VALUES (?, ?)").run("Tenant H Org", "tenant-h.com").lastInsertRowid);

//     await repo.linkOrganization(tenantId, orgId, userId, "external_auditor");

//     const count = db.prepare("SELECT COUNT(*) AS count FROM tenant_organizations WHERE tenant_id = ? AND organization_id = ? AND granted_role = ? AND user_id = ?").get(
//       tenantId,
//       orgId,
//       "external_auditor",
//       userId,
//     ).count;

//     expect(count).toBe(1);
//   });

// test("getMonthlyScanCount counts only current-month scans and handles missing tenant", async () => {
//   const db = createDatabase();
//   const repo = new SQLiteTenantRepository(db);

//   const tenantId = await repo.createTenant({ name: "Tenant I", tenantType: "company_internal" });
  
//   const now = new Date();
//   const currentMonth = now.toISOString();
  
//   // Mes pasado
//   const prevDate = new Date();
//   prevDate.setUTCMonth(prevDate.getUTCMonth() - 1);
//   const previousMonth = prevDate.toISOString();

//   // Año pasado
//   const lastYearDate = new Date();
//   lastYearDate.setUTCFullYear(lastYearDate.getUTCFullYear() - 1);
//   const lastYear = lastYearDate.toISOString();

//   const insert = db.prepare(
//     "INSERT INTO scans (tenant_id, organization_id, target_root, created_at) VALUES (?, ?, ?, ?)"
//   );
  
//   insert.run(tenantId, null, "current1.com", currentMonth);
//   insert.run(tenantId, null, "current2.com", currentMonth);
//   insert.run(tenantId, null, "lastyear.com", lastYear);
//   insert.run(tenantId, null, "prevmonth.com", previousMonth);

//   // Await obligatorio por ser un método asíncrono
//   expect(await repo.getMonthlyScanCount(tenantId)).toBe(2);
//   expect(await repo.getMonthlyScanCount(9999)).toBe(0);
// });
// });
