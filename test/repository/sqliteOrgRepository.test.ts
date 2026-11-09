// import { describe, test, expect, beforeEach, afterEach } from "bun:test";
// import { Database } from "bun:sqlite";
// import {SQLiteOrganizationRepository} from "../../src/organizations/repository"
// import { GrantedRole } from '../../src/types';


// describe("SQLiteOrganizationRepository - Security & Logical Edge Cases Audit", () => {
//   let db: Database;
//   let repo: SQLiteOrganizationRepository;

//   beforeEach(() => {
//     db = new Database(":memory:");

//     // DDL para replicar las tablas involucradas en SQLite
//     db.run(`
//       CREATE TABLE IF NOT EXISTS organizations (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         name TEXT NOT NULL,
//         root_domain TEXT UNIQUE NOT NULL,
//         verification_token TEXT,
//         verified INTEGER DEFAULT 0
//       );

//       CREATE TABLE IF NOT EXISTS users (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         email TEXT NOT NULL
//       );

//       CREATE TABLE IF NOT EXISTS tenant_organizations (
//         tenant_id INTEGER NOT NULL,
//         organization_id INTEGER NOT NULL,
//         user_id INTEGER NOT NULL,
//         granted_role TEXT NOT NULL,
//         invited_by INTEGER,
//         created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
//         PRIMARY KEY (tenant_id, user_id, organization_id)
//       );

//       CREATE TABLE IF NOT EXISTS invitations (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         tenant_id INTEGER NOT NULL,
//         organization_id INTEGER NOT NULL,
//         email TEXT NOT NULL,
//         token TEXT NOT NULL UNIQUE,
//         role TEXT NOT NULL,
//         invited_by INTEGER NOT NULL,
//         status TEXT DEFAULT 'PENDING',
//         accepted INTEGER DEFAULT 0,
//         accepted_by INTEGER,
//         expires_at TEXT,
//         created_at DATETIME DEFAULT CURRENT_TIMESTAMP
//       );
//     `);

//     repo = new SQLiteOrganizationRepository(db);
//   });

//   afterEach(() => {
//     db.close();
//   });

//   describe("SQL Injection & Input Bypasses", () => {
//     test("`findByDomain` debe tratar payloads de SQLi como cadenas literales sin romper la consulta", async () => {
//       // Inyección intentando hacer bypass de WHERE con UNION o tautología
//       const sqliPayload = "mercadolibre.com' OR '1'='1";
      
//       db.run(
//         "INSERT INTO organizations (name, root_domain) VALUES ('Target Fake', 'mercadolibre.com')"
//       );

//       const result = await repo.findByDomain(sqliPayload);
//       expect(result).toBeNull();
//     });

//     test("`findInvitationByToken` no debe filtrar registros arbitrarios usando tokens inyectados", async () => {
//       const sqliToken = "' OR status = 'PENDING' --";

//       db.run(`
//         INSERT INTO invitations (tenant_id, organization_id, email, token, role, invited_by)
//         VALUES (1, 10, 'victim@company.com', 'valid-token-123', 'internal_owner', 1)
//       `);

//       const result = await repo.findInvitationByToken(sqliToken);
//       expect(result).toBeNull();
//     });
//   });

//   describe("Multi-Tenant Isolation & Access Control Boundaries", () => {
//     test("`findUserOrganizationByDomain` debe rechazar acceso si el usuario no pertenece al tenant indicado", async () => {
//       const orgId = await repo.create("Empresa Test", "empresa.com", "token-1");

//       // Usuario 10 vinculado a Tenant 1
//       await repo.linkTenant(1, Number(orgId), 10, "internal_owner");

//       // Intento de consulta por parte de Tenant 2 (diferente) usando los datos del mismo usuario
//       const crossTenantAccess = await repo.findUserOrganizationByDomain("empresa.com", 10, 2);
//       expect(crossTenantAccess).toBeUndefined();
//     });

//     test("`getAllMembersByOrgId` solo debe retornar miembros pertenecientes al tenant_id solicitado", async () => {
//       const orgId = Number(await repo.create("Org Compartida", "compartida.com", "tok"));

//       db.run("INSERT INTO users (id, email) VALUES (1, 'u1@tenant1.com'), (2, 'u2@tenant2.com')");

//       // Vincular usuario 1 en Tenant 1 y usuario 2 en Tenant 2 sobre la misma Org
//       await repo.linkTenant(1, orgId, 1, "internal_owner");
//       await repo.linkTenant(2, orgId, 2, "external_auditor");

//       const membersTenant1 = await repo.getAllMembersByOrgId(orgId, 1);
//       expect(membersTenant1).toHaveLength(1);
//       expect(membersTenant1[0].email).toBe("u1@tenant1.com");

//       const membersTenant2 = await repo.getAllMembersByOrgId(orgId, 2);
//       expect(membersTenant2).toHaveLength(1);
//       expect(membersTenant2[0].email).toBe("u2@tenant2.com");
//     });
//   });

//   describe("Role Mutations & State Lifecycle", () => {
//     test("`linkTenant` con ON CONFLICT debe actualizar el rol existente correctamente", async () => {
//       const orgId = Number(await repo.create("Corp", "corp.com", "tok"));

//       // Asignar primer rol
//       await repo.linkTenant(1, orgId, 5, "viewer");
//       let roleInfo = await repo.getMemberRole(5, orgId);
//       expect(roleInfo?.grantedRole).toBe("viewer" as GrantedRole);

//       // Re-vincular cambiando el rol (Upsert por la cláusula ON CONFLICT)
//       await repo.linkTenant(1, orgId, 5, "internal_owner");
//       roleInfo = await repo.getMemberRole(5, orgId);
//       expect(roleInfo?.grantedRole).toBe("internal_owner" as GrantedRole);
//     });

//     test("`markInvitationAccepted` no debe permitir re-aceptar una invitación expirada o ya procesada", async () => {
//       const invId = await repo.createInvitation(
//         1,
//         100,
//         "invitee@test.com",
//         "secret-token",
//         "viewer",
//         1,
//         null
//       );

//       // Primera aceptación (Exitosa)
//       const firstAttempt = await repo.markInvitationAccepted(invId, 5);
//       expect(firstAttempt).toBe(true);

//       // Segunda aceptación sobre la misma invitación (Debe retornar false por ya no estar en PENDING)
//       const secondAttempt = await repo.markInvitationAccepted(invId, 5);
//       expect(secondAttempt).toBe(false);
//     });

//     test("`updateMemberRole` debe retornar false si se intenta modificar un usuario/org inasistente", async () => {
//       const updated = await repo.updateMemberRole(999, 999, 999, "external_auditor");
//       expect(updated).toBe(false);
//     });
//   });

//   describe("FindOrCreate Dynamic Fallbacks", () => {
//     test("`findOrCreate` debe retornar el id existente sin crear duplicados si el dominio ya existe", async () => {
//       const initialId = await repo.create("Mercado Libre", "mercadolibre.com", "token-init");

//       const resolvedId = await repo.findOrCreate("mercadolibre.com");
//       expect(resolvedId).toBe(Number(initialId));

//       const count = db.prepare("SELECT COUNT(*) as total FROM organizations WHERE root_domain = 'mercadolibre.com'").get() as { total: number };
//       expect(count.total).toBe(1);
//     });
//   });
// });
