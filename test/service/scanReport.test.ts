// import { afterEach, beforeEach, describe, expect, test } from "bun:test";
// import { Database } from "bun:sqlite";
// import { SQLiteScanRepository } from "../../src/scanner/repository";
// import { ScanReportPdfService } from "../../src/scanner/services/scanReportPdfService";
// import { ScanService } from "../../src/scanner/service";

// describe("Scanner report data and PDF", () => {
//   let db: Database;
//   let repository: SQLiteScanRepository;

//   beforeEach(() => {
//     db = new Database(":memory:");
//     db.exec(`
//       CREATE TABLE tenants (id INTEGER PRIMARY KEY, tenant_type TEXT NOT NULL);
//       CREATE TABLE scans (
//         id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, organization_id INTEGER,
//         target_root TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL
//       );
//       CREATE TABLE tenant_organizations (
//         tenant_id INTEGER, organization_id INTEGER, user_id INTEGER,
//         granted_role TEXT
//       );
//       CREATE TABLE targets (
//         id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL, host TEXT NOT NULL,
//         ip TEXT, url TEXT, status_code INTEGER, title TEXT, webserver TEXT,
//         priority INTEGER, cdn INTEGER, scan_status TEXT, analysis_phase INTEGER,
//         analysis_state TEXT, analysis_confidence TEXT, evidence_json TEXT,
//         hsts INTEGER, csp INTEGER, xfo INTEGER, nosniff INTEGER, root_domain TEXT
//       );
//       CREATE TABLE ports (
//         id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, service TEXT,
//         version TEXT, protocol INTEGER, transport INTEGER
//       );
//       CREATE TABLE http_stack (id INTEGER PRIMARY KEY, target_id INTEGER, name TEXT, version TEXT);
//       CREATE TABLE http_attempts (
//         id INTEGER PRIMARY KEY, target_id INTEGER, ordinal INTEGER, kind TEXT,
//         method TEXT, request_header TEXT, status_code INTEGER, size_bytes INTEGER,
//         size_complete INTEGER, error TEXT, attempted_at TEXT
//       );
//       CREATE TABLE infrastructure (
//         scan_id INTEGER, ip TEXT, asn TEXT, asn_owner TEXT, country TEXT,
//         region TEXT, isCloud INTEGER, isProxy INTEGER
//       );
//       CREATE TABLE whois_data (
//         root_domain TEXT, registrar TEXT, creationDate TEXT, expirationDate TEXT,
//         nameServers TEXT
//       );
//       CREATE TABLE scan_changes (
//         id INTEGER PRIMARY KEY, scan_id INTEGER, host TEXT, change_type INTEGER,
//         field_changed TEXT, old_value TEXT, new_value TEXT, created_at TEXT
//       );

//       INSERT INTO tenants VALUES (1, 'company_internal');
//       INSERT INTO tenants VALUES (2, 'mssp_auditor');
//       INSERT INTO scans VALUES (10, 1, 20, 'example.com', 'completed', '2026-10-02T10:00:00Z');
//       INSERT INTO scans VALUES (11, 2, NULL, 'mssp-client.example', 'completed', '2026-10-02T11:00:00Z');
//       INSERT INTO tenant_organizations VALUES (1, 20, 7, 'internal_owner');
//       INSERT INTO tenant_organizations VALUES (1, 20, 8, 'viewer');
//       INSERT INTO targets (
//         id, scan_id, host, ip, url, status_code, title, webserver, priority,
//         cdn, scan_status, analysis_phase, analysis_state, analysis_confidence,
//         evidence_json, hsts, csp, xfo, nosniff, root_domain
//       ) VALUES (
//         100, 10, 'app.example.com', '192.0.2.10', 'https://app.example.com',
//         403, 'Forbidden', 'nginx', 2, 0, 'DONE', 3, 'complete', 'medium',
//         '{"dns":true,"http":true,"nmap":true}', 1, 0, 1, 1, 'example.com'
//       );
//       INSERT INTO ports VALUES (1, 100, 443, 'https', 'nginx', 2, 20);
//       INSERT INTO http_stack VALUES (1, 100, 'nginx', '1.25');
//       INSERT INTO http_attempts VALUES (
//         1, 100, 0, 'baseline', 'GET', NULL, 403, 18, 1, NULL,
//         '2026-10-02T10:01:00Z'
//       );
//       INSERT INTO infrastructure VALUES (10, '192.0.2.10', 'AS64500', 'Example Networks', 'US', 'CA', 0, 0);
//       INSERT INTO whois_data VALUES ('example.com', 'Example Registrar', '2000-01-01', '2030-01-01', '["ns1.example.com"]');
//       INSERT INTO scan_changes VALUES (1, 10, 'app.example.com', 1, 'status_code', '200', '403', '2026-10-02T10:02:00Z');
//     `);
//     repository = new SQLiteScanRepository(db);
//   });

//   afterEach(() => db.close());

//   test("returns tenant-scoped observed data and renders a valid PDF", async () => {
//     const report = await repository.getScanReportData(10, 1, 7);
//     expect(report).not.toBeNull();
//     expect(report?.scan.totalHosts).toBe(1);
//     expect(report?.scan.phase3Hosts).toBe(1);
//     expect(report?.scan.internalOwnerAccess).toBe(1);
//     expect(report?.targets[0]?.host).toBe("app.example.com");
//     expect(JSON.parse(report?.targets[0]?.attemptsJson || "[]")[0].sizeBytes).toBe(18);
//     expect(report?.totalChanges).toBe(1);

//     const pdf = await new ScanReportPdfService().generate(report!);
//     expect(new TextDecoder().decode(pdf.slice(0, 8))).toStartWith("%PDF-");
//   });

//   test("does not return a scan belonging to another tenant", async () => {
//     await expect(repository.getScanReportData(10, 999, 7)).resolves.toBeNull();
//   });

//   test("allows only internal owners for company scans", async () => {
//     const service = new ScanService(
//       repository,
//       {} as never,
//       new ScanReportPdfService(),
//     );

//     const ownerResult = await service.generateScanReport(10, 1, 7, "company_internal");
//     expect(ownerResult.kind).toBe("ok");
//     await expect(service.generateScanReport(10, 1, 8, "company_internal")).resolves.toEqual({
//       kind: "forbidden",
//     });
//     await expect(service.generateScanReport(10, 1, 7, "mssp_auditor")).resolves.toEqual({
//       kind: "forbidden",
//     });
//   });

//   test("allows MSSP auditors to export scans in their own tenant", async () => {
//     const service = new ScanService(repository, {} as never, new ScanReportPdfService());
//     const result = await service.generateScanReport(11, 2, 9, "mssp_auditor");
//     expect(result.kind).toBe("ok");
//   });
// });
