// import { describe, test, expect } from "bun:test";
// import { Database } from "bun:sqlite";
// import { OrganizationController } from "../../src/organizations/controller";
// import { OrganizationService } from "../../src/organizations/service";
// import { requireOrgRole } from "../../middlewares/orgrole";
// import { emailService } from "../../helpers/emailService";
// import { closedSchemaTables } from "../../infra/schema";
// import type { AuthContext, OrgAuthContext } from "../../src/types";
// import type { UserService } from "../../src/users/service";

// function jsonRequest(body: unknown, url = "http://localhost/api/org/test"): Request {
//   return new Request(url, {
//     method: "POST",
//     headers: { "content-type": "application/json" },
//     body: JSON.stringify(body),
//   });
// }

// function getRequest(url: string): Request {
//   return new Request(url, { method: "GET" });
// }

// function makeOrgContext(overrides: Partial<AuthContext & { orgId: number; orgRole: string; orgDomain: string }> = {}): OrgAuthContext {
//   return {
//     userId: 1,
//     tenantId: 1,
//     role: "user",
//     planTier: "free",
//     userStatus: "active",
//     orgId: 1,
//     orgRole: "internal_owner",
//     orgDomain: "example.com",
//     ...overrides,
//   } as OrgAuthContext;
// }

// function createDatabase(): Database {
//   const db = new Database(":memory:");
//   db.exec("PRAGMA foreign_keys = ON;");
//   db.exec(closedSchemaTables);
//   return db;
// }

// describe("OrganizationController Happy Path", () => {
//   test("findOrgByDomainOrCreate normalizes domain and returns id", async () => {
//     const fakeService = {
//       findOrCreateOrganization: async (domain: string) => {
//         expect(domain).toBe("example.com");
//         return 42;
//       },
//     } as unknown as OrganizationService;

//     const controller = new OrganizationController(fakeService, {} as UserService);
//     const orgId = await controller.findOrgByDomainOrCreate("  HTTPS://WWW.Example.COM  ");

//     expect(orgId).toBe(42);
//   });

//   test("findOrgByDomainOrCreate handles public suffixes like co.uk", async () => {
//     const fakeService = {
//       findOrCreateOrganization: async (domain: string) => {
//         expect(domain).toBe("example.co.uk");
//         return 99;
//       },
//     } as unknown as OrganizationService;

//     const controller = new OrganizationController(fakeService, {} as UserService);
//     const orgId = await controller.findOrgByDomainOrCreate("https://www.example.co.uk");

//     expect(orgId).toBe(99);
//   });

//   test("validateOrg happy path returns 200", async () => {
//     const fakeService = {
//       findOrCreateOrganization: async (domain: string) => {
//         expect(domain).toBe("example.com");
//         return 42;
//       },
//       validateOwnership: async ({ domain, tenantId, userId }: { domain: string; tenantId: number; userId: number }) => {
//         expect(domain).toBe("example.com");
//         expect(tenantId).toBe(1);
//         expect(userId).toBe(1);
//         return true;
//       },
//     } as unknown as OrganizationService;

//     const controller = new OrganizationController(fakeService, {} as UserService);
//     const context = makeOrgContext({ orgDomain: "example.com" });
//     const response = await controller.validateOrg(
//       jsonRequest({ domain: "https://example.com" }),
//       context,
//     );

//     expect(response.status).toBe(200);
//     expect(await response.json()).toEqual({ message: "La Organización se validó exitosamente", domain: "example.com" });
//   });

//   test("getAllMembers returns the member list for a valid owner", async () => {
//     const fakeService = {
//       getMembers: async (orgId: number, tenantId: number) => {
//         expect(orgId).toBe(1);
//         expect(tenantId).toBe(1);
//         return [
//           { userId: 1, email: "owner@example.com", grantedRole: "internal_owner", joinedAt: "2026-01-01", invitedByEmail: null },
//         ];
//       },
//     } as unknown as OrganizationService;

//     const controller = new OrganizationController(fakeService, {} as UserService);
//     const response = await controller.getAllMembers(getRequest("http://localhost/api/org/members?orgId=1"), makeOrgContext());

//     expect(response.status).toBe(200);
//     expect(await response.json()).toEqual({ members: [{ userId: 1, email: "owner@example.com", grantedRole: "internal_owner", joinedAt: "2026-01-01", invitedByEmail: null }] });
//   });

//   test("addMember returns 200 when the target user exists and orgId matches", async () => {
//     const fakeService = {
//       addMember: async (tenantId: number, orgId: number, userId: number, role: string, invitedBy: number) => {
//         expect(tenantId).toBe(1);
//         expect(orgId).toBe(1);
//         expect(userId).toBe(2);
//         expect(role).toBe("viewer");
//         expect(invitedBy).toBe(1);
//         return true;
//       },
//     } as unknown as OrganizationService;

//     const fakeUserService = {
//       findUserByEmail: async (email: string) => ({ id: 2, email }),
//     } as unknown as UserService;

//     const controller = new OrganizationController(fakeService, fakeUserService);
//     const response = await controller.addMember(
//       jsonRequest({ orgId: 1, email: "guest@example.com", role: "viewer" }),
//       makeOrgContext(),
//     );

//     expect(response.status).toBe(200);
//     expect(await response.json()).toEqual({
//       message: "Miembro agregado correctamente a la organización.",
//       data: true,
//     });
//   });

//   test("inviteMember returns 201 and attempts to send an invitation email", async () => {
//     const fakeService = {
//       createInvitation: async () => ({ id: 1, token: "invite-token-1" }),
//     } as unknown as OrganizationService;

//     const originalSendInvitationEmail = emailService.sendInvitationEmail;
//     const emailEvents: Array<{ email: string; token: string; acceptUrl: string }> = [];
//     emailService.sendInvitationEmail = async (email: string, token: string, acceptUrl?: string) => {
//       emailEvents.push({ email, token, acceptUrl: acceptUrl || "" });
//     };

//     try {
//       const controller = new OrganizationController(fakeService, {} as UserService);
//       const response = await controller.inviteMember(
//         jsonRequest({ orgId: 1, email: "guest@example.com", role: "viewer" }),
//         makeOrgContext(),
//       );

//       expect(response.status).toBe(201);
//       expect(await response.json()).toEqual({
//         message: "Invitación enviada.",
//         data: { id: 1, token: "invite-token-1" },
//       });
//       expect(emailEvents).toHaveLength(1);
//       expect(emailEvents[0].email).toBe("guest@example.com");
//       expect(emailEvents[0].token).toBe("invite-token-1");
//     } finally {
//       emailService.sendInvitationEmail = originalSendInvitationEmail;
//     }
//   });

//   test("acceptInvite returns 200 when token and user match", async () => {
//     const fakeService = {
//       acceptInvitation: async (token: string, userId: number, userEmail: string) => {
//         expect(token).toBe("token-12345");
//         expect(userId).toBe(1);
//         expect(userEmail).toBe("owner@example.com");
//         return true;
//       },
//     } as unknown as OrganizationService;

//     const fakeUserService = {
//       getUserById: async (userId: number) => ({ id: userId, email: "owner@example.com" }),
//     } as unknown as UserService;

//     const controller = new OrganizationController(fakeService, fakeUserService);
//     const response = await controller.acceptInvite(
//       jsonRequest({ token: "token-12345" }, "http://localhost/8080/api/org/invite/accept"),
//       { userId: 1, tenantId: 1, role: "user", planTier: "free", userStatus: "active" },
//     );

//     expect(response.status).toBe(200);
//     expect(await response.json()).toEqual({ message: "Invitación aceptada", data: true });
//   });

//   test("rejectInvite returns 200 when invite rejection succeeds", async () => {
//     const fakeService = {
//       rejectInvitation: async (token: string, email: string) => {
//         expect(token).toBe("token-456");
//         expect(email).toBe("owner@example.com");
//         return true;
//       },
//     } as unknown as OrganizationService;

//     const fakeUserService = {
//       getUserById: async (userId: number) => ({ id: userId, email: "owner@example.com" }),
//     } as unknown as UserService;

//     const controller = new OrganizationController(fakeService, fakeUserService);
//     const response = await controller.rejectInvite(
//       jsonRequest({ token: "token-456" }),
//       { userId: 1, tenantId: 1, role: "user", planTier: "free", userStatus: "active" },
//     );

//     expect(response.status).toBe(200);
//     expect(await response.json()).toEqual({ message: "Invitación rechazada" });
//   });

//   test("updateMember returns 200 when role update is performed", async () => {
//     const fakeService = {
//       updateMemberRole: async (tenantId: number, orgId: number, targetUserId: number, newRole: string) => {
//         expect(tenantId).toBe(1);
//         expect(orgId).toBe(1);
//         expect(targetUserId).toBe(2);
//         expect(newRole).toBe("viewer");
//         return true;
//       },
//     } as unknown as OrganizationService;

//     const controller = new OrganizationController(fakeService, {} as UserService);
//     const response = await controller.updateMember(
//       jsonRequest({ targetUserId: 2, newRole: "viewer" }),
//       makeOrgContext(),
//     );

//     expect(response.status).toBe(200);
//     expect(await response.json()).toEqual({ body: true });
//   });
// });

// describe("OrganizationController Chaos & Destructive Cases", () => {
//   test("unauthenticated middleware rejects with 401", async () => {
//     const middleware = requireOrgRole(["internal_owner"]);
//     const result = await middleware(getRequest("http://localhost/api/org/invite/list?orgId=1"), undefined);

//     expect(result.errorResponse).toBeDefined();
//     expect(result.errorResponse?.status).toBe(401);
//   });

//   test("tenant A cannot access tenant B organization resources via middleware", async () => {
//     const fakeRepo = {
//       getMemberRole: async (_userId: number, orgId: number) => {
//         if (orgId === 20) {
//           return { grantedRole: "internal_owner", orgDomain: "org-b.com", organizationId: 20 };
//         }
//         return null;
//       },
//     };

//     const middleware = requireOrgRole(["internal_owner"], fakeRepo as any);
//     const req = getRequest("http://localhost/api/org/invite/list?orgId=10");
//     const result = await middleware(req, {
//       userId: 5,
//       tenantId: 2,
//       role: "platform_admin",
//       planTier: "free",
//       userStatus: "active",
//     } as AuthContext);

//     expect(result.errorResponse).toBeDefined();
//     expect(result.errorResponse?.status).toBe(403);
//   });

//   test("addMember cross-org mismatch returns 403", async () => {
//     const fakeService = {
//       addMember: async () => true,
//     } as unknown as OrganizationService;
//     const fakeUserService = {
//       findUserByEmail: async () => ({ id: 2, email: "guest@other.com" }),
//     } as unknown as UserService;

//     const controller = new OrganizationController(fakeService, fakeUserService);
//     const response = await controller.addMember(
//       jsonRequest({ orgId: 2, email: "guest@other.com", role: "viewer" }),
//       makeOrgContext({ orgId: 1 }),
//     );

//     expect(response.status).toBe(403);
//     expect(await response.json()).toMatchObject({ error: "Forbidden" });
//   });

//   test("non-owner role cannot perform internal_owner actions", async () => {
//     const fakeRepo = {
//       getMemberRole: async () => ({ grantedRole: "external_auditor", orgDomain: "org-a.com", organizationId: 1 }),
//     };
//     const middleware = requireOrgRole(["internal_owner"], fakeRepo as any);

//     const result = await middleware(getRequest("http://localhost/api/org/invite/list?orgId=1"), {
//       userId: 1,
//       tenantId: 1,
//       role: "user",
//       planTier: "free",
//       userStatus: "active",
//     } as AuthContext);

//     expect(result.errorResponse).toBeDefined();
//     expect(result.errorResponse?.status).toBe(403);
//   });

//   test("invalid orgId payloads produce 400 from middleware", async () => {
//     const fakeRepo = { getMemberRole: async () => null };
//     const middleware = requireOrgRole(["internal_owner"], fakeRepo as any);

//     const negative = await middleware(getRequest("http://localhost/api/org/invite/list?orgId=-1"), {
//       userId: 1,
//       tenantId: 1,
//       role: "user",
//       planTier: "free",
//       userStatus: "active",
//     } as AuthContext);

//     expect(negative.errorResponse?.status).toBe(400);

//     const uuidId = await middleware(getRequest("http://localhost/api/org/invite/list?orgId=330e8400-e29b-41d4-a716-446655440000"), {
//       userId: 1,
//       tenantId: 1,
//       role: "user",
//       planTier: "free",
//       userStatus: "active",
//     } as AuthContext);

//     expect(uuidId.errorResponse?.status).toBe(400);
//   });

//   test("inviteMember fuzzing rejects malformed payloads with 400", async () => {
//     const controller = new OrganizationController({} as OrganizationService, {} as UserService);
//     const response = await controller.inviteMember(
//       jsonRequest({ orgId: "not-a-number", email: ["x"], role: {} }),
//       makeOrgContext(),
//     );

//     expect(response.status).toBe(400);
//   });

//   test("updateMember fuzzing rejects invalid numeric payloads with 400", async () => {
//     const controller = new OrganizationController({} as OrganizationService, {} as UserService);
//     const response = await controller.updateMember(
//       jsonRequest({ targetUserId: "-5", newRole: "viewer" }),
//       makeOrgContext(),
//     );

//     expect(response.status).toBe(400);
//   });

//   test("findOrgByDomainOrCreate boundary normalization handles uppercase and trailing spaces", async () => {
//     const fakeService = {
//       findOrCreateOrganization: async (domain: string) => {
//         expect(domain).toBe("example.com");
//         return 99;
//       },
//     } as unknown as OrganizationService;

//     const controller = new OrganizationController(fakeService, {} as UserService);
//     const orgId = await controller.findOrgByDomainOrCreate("  HTTPS://WWW.ExAmPlE.COM/  ");

//     expect(orgId).toBe(99);
//   });
// });

// describe("OrganizationService & Repository Integration", () => {
//   test("duplicate organization creation returns the same id", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);
//     const service = new OrganizationService(repo);

//     const first = await service.findOrCreateOrganization("example.com");
//     const second = await service.findOrCreateOrganization("example.com");

//     expect(second).toBe(first);
//   });

//   test("delete organization cascades tenant membership cleanup", async () => {
//     const db = createDatabase();
//     const repo = new SQLiteOrganizationRepository(db);
//     const service = new OrganizationService(repo);

//     const tenantResult = db.prepare("INSERT INTO tenants (name) VALUES (?)").run("Tenant A");
//     const tenantId = Number(tenantResult.lastInsertRowid);
//     const userResult = db
//       .prepare("INSERT INTO users (tenant_id, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?)")
//       .run(tenantId, "owner@example.com", "hash", "user", "active");
//     const userId = Number(userResult.lastInsertRowid);
//     const orgId = Number(await service.findOrCreateOrganization("example.com"));

//     await repo.linkTenant(tenantId, orgId, userId, "internal_owner");

//     const membershipCount = db.prepare("SELECT COUNT(*) AS count FROM tenant_organizations WHERE organization_id = ?").get(orgId).count;
//     expect(membershipCount).toBe(1);

//     db.prepare("DELETE FROM organizations WHERE id = ?").run(orgId);

//     const remainingMemberships = db.prepare("SELECT COUNT(*) AS count FROM tenant_organizations WHERE organization_id = ?").get(orgId).count;
//     expect(remainingMemberships).toBe(0);
//   });
// });
