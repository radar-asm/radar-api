// import { describe, test, expect, beforeEach, afterEach } from "bun:test";
// import { Database } from "bun:sqlite";
// import { SQLiteScanRepository } from "../../src/scanner/repository"; // Ajustá la ruta según tu estructura

// describe("SQLiteScanRepository - SQL Injection & Data Sanitization Audit", () => {
//   let db: Database;
//   let repo: SQLiteScanRepository;

//   beforeEach(() => {
//     db = new Database(":memory:");

//     // Schema mínimo para testing
//     db.run(`
//       CREATE TABLE scans (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         tenant_id INTEGER,
//         organization_id INTEGER,
//         user_id INTEGER,
//         target_root TEXT,
//         created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
//         status TEXT
//       );
//       CREATE TABLE whois_data (
//         root_domain TEXT PRIMARY KEY,
//         registrar TEXT,
//         creationDate TEXT,
//         expirationDate TEXT,
//         nameServers TEXT,
//         raw TEXT,
//         emails TEXT
//       );
//       CREATE TABLE targets (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         scan_id INTEGER,
//         host TEXT,
//         ip TEXT,
//         url TEXT,
//         status_code INTEGER,
//         title TEXT,
//         webserver TEXT,
//         cdn INTEGER,
//         priority INTEGER,
//         app_status INTEGER,
//         is_server_trustful INTEGER,
//         hsts INTEGER, csp INTEGER, xfo INTEGER, nosniff INTEGER,
//         scan_status TEXT,
//         root_domain TEXT
//       );
//       CREATE TABLE infrastructure (
//         scan_id INTEGER,
//         ip TEXT,
//         asn TEXT,
//         asn_owner TEXT,
//         org TEXT,
//         country TEXT,
//         asname TEXT,
//         region TEXT,
//         hosting INTEGER,
//         isCloud INTEGER,
//         isProxy INTEGER,
//         reverse TEXT,
//         last_updated DATETIME,
//         PRIMARY KEY(scan_id, ip)
//       );
//       CREATE TABLE ports (
//         target_id INTEGER,
//         port INTEGER,
//         protocol INTEGER,
//         transport INTEGER,
//         service TEXT,
//         version TEXT
//       );
//       CREATE TABLE http_stack (
//         target_id INTEGER,
//         name TEXT,
//         version TEXT
//       );
//       CREATE TABLE http_attempts (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         target_id INTEGER NOT NULL,
//         ordinal INTEGER NOT NULL,
//         kind TEXT NOT NULL,
//         method TEXT NOT NULL,
//         request_header TEXT,
//         status_code INTEGER,
//         size_bytes INTEGER,
//         size_complete INTEGER,
//         error TEXT,
//         attempted_at TEXT NOT NULL,
//         UNIQUE(target_id, ordinal)
//       );
//     `);

//     repo = new SQLiteScanRepository(db);
//   });

//   afterEach(() => {
//     db.close();
//   });

//   test("returns the persisted target ID instead of the scan ID", async () => {
//     const scanId = await repo.createScan(1, 100, "example.com");
//     await repo.saveUpdateByWebhook(scanId, { host: "first.example.com" } as any, 1, 200, true);

//     const targetId = await repo.saveUpdateByWebhook(
//       scanId,
//       { host: "second.example.com" } as any,
//       1,
//       200,
//       true,
//     );
//     const targetRow = db
//       .prepare("SELECT id FROM targets WHERE scan_id = ? AND host = ?")
//       .get(scanId, "second.example.com") as { id: number };

//     expect(targetId).toBe(targetRow.id);
//     expect(targetId).not.toBe(scanId);
//   });

//   test("Debe neutralizar payloads SQLi en campos string al guardar webhook", async () => {
//     const scanId = await repo.createScan(1, 100, "example.com");

//     const sqliPayload = "'; DROP TABLE targets; --";
//     const maliciousTarget: any = {
//       host: `subdomain.${sqliPayload}`,
//       ip: "127.0.0.1",
//       url: `http://subdomain.${sqliPayload}`,
//       status_code: 200,
//       title: sqliPayload,
//       webserver: sqliPayload,
//       cdn: 0,
//       open_ports: [
//         { port: 80, protocol: 1, transport: 6, service: sqliPayload, version: sqliPayload }
//       ],
//       http_stack: [
//         { name: sqliPayload, version: sqliPayload }
//       ]
//     };

//     const targetId = await repo.saveUpdateByWebhook(scanId, maliciousTarget, 1, 200, true);
//     expect(targetId).toBeGreaterThan(0);

//     // La tabla targets debe seguir existiendo intacta
//     const count = db.prepare("SELECT COUNT(*) as c FROM targets").get() as { c: number };
//     expect(count.c).toBe(1);

//     // El payload debe haberse guardado como texto literal y no ejecutado
//     const targetRow = db.prepare("SELECT id, title, webserver FROM targets WHERE scan_id = ?").get(scanId) as any;
//     expect(targetId).toBe(targetRow.id);
//     expect(targetRow.title).toBe(sqliPayload);
//     expect(targetRow.webserver).toBe(sqliPayload);
//   });

//   test("no permite que fase 2 degrade un target ya completado en fase 3", async () => {
//     const scanId = await repo.createScan(1, 100, "example.com");

//     await repo.saveUpdateByWebhook(
//       scanId,
//       {
//         host: "app.example.com",
//         ip: "127.0.0.1",
//         url: "https://app.example.com",
//         status_code: 200,
//         cdn: 1,
//         analysis_phase: 3,
//         analysis_state: "complete",
//         analysis_confidence: "high",
//         evidence: { dns: true, asn: true, http: true, whois: true, nmap: true, whatweb: true },
//         open_ports: [{ port: 443, protocol: 2, transport: 20, service: "https", version: "nginx" }],
//         http_stack: [{ name: "nginx", version: "1.25" }],
//       } as any,
//       3,
//       200,
//       true,
//     );

//     await repo.saveUpdateByWebhook(
//       scanId,
//       {
//         host: "app.example.com",
//         ip: "127.0.0.1",
//         url: "http://app.example.com",
//         status_code: 301,
//         cdn: 0,
//         analysis_phase: 2,
//         analysis_state: "partial",
//         analysis_confidence: "low",
//         evidence: { dns: true, asn: true, http: true, whois: false, nmap: false, whatweb: false },
//         open_ports: [{ port: 80, protocol: 1, transport: 20, service: "http", version: null }],
//         http_stack: [{ name: "apache", version: null }],
//       } as any,
//       1,
//       301,
//       false,
//     );

//     const target = db.prepare("SELECT analysis_phase, analysis_state, analysis_confidence, cdn FROM targets WHERE host = ?").get("app.example.com") as any;
//     const ports = db.prepare("SELECT port FROM ports WHERE target_id = (SELECT id FROM targets WHERE host = ?)").all("app.example.com") as Array<{ port: number }>;
//     expect(target.analysis_phase).toBe(3);
//     expect(target.analysis_state).toBe("complete");
//     expect(target.analysis_confidence).toBe("medium");
//     expect(target.cdn).toBe(1);
//     expect(ports.map((port) => port.port)).toEqual([443]);
//   });

//   test("propaga una sola inteligencia ip-api por IP y conserva sus campos", async () => {
//     const scanId = await repo.createScan(1, 100, "scanme.org");
//     db.prepare("INSERT INTO targets (scan_id, host, ip) VALUES (?, ?, ?), (?, ?, ?)").run(
//       scanId,
//       "nmap.scanme.org",
//       "45.33.32.156",
//       scanId,
//       "www.scanme.org",
//       "45.33.32.156",
//     );

//     await repo.propagateIpIntelligence(scanId, "45.33.32.156", {
//       as: "AS63949 Akamai Connected Cloud",
//       asname: "AKAMAI-LINODE-AP",
//       org: "Linode",
//       country: "United States",
//       regionName: "California",
//       hosting: true,
//       proxy: false,
//       reverse: "nmap.scanme.org",
//       status: "success",
//     } as any);

//     const infra = db.prepare("SELECT * FROM infrastructure WHERE scan_id = ? AND ip = ?").get(
//       scanId,
//       "45.33.32.156",
//     ) as any;
//     expect(infra.asn).toBe("AS63949");
//     expect(infra.asn_owner).toBe("AS63949 Akamai Connected Cloud");
//     expect(infra.asname).toBe("AKAMAI-LINODE-AP");
//     expect(infra.region).toBe("California");
//     expect(infra.hosting).toBe(1);
//     expect(infra.isCloud).toBe(1);
//     expect(infra.isProxy).toBe(0);
//     expect(infra.ip_api_enriched).toBe(1);
//   });

//   test("findTargetsMetadataByScanId devuelve el ASN asociado al IP del target", async (): Promise<void> => {
//     const scanId = await repo.createScan(1, 100, "example.com");
//     db.prepare("INSERT INTO targets (scan_id, host, ip) VALUES (?, ?, ?)").run(
//       scanId,
//       "app.example.com",
//       "203.0.113.10",
//     );
//     db.prepare("INSERT INTO infrastructure (scan_id, ip, asn) VALUES (?, ?, ?)").run(
//       scanId,
//       "203.0.113.10",
//       "AS63949",
//     );

//     const targets = await repo.findTargetsMetadataByScanId(scanId, 1);

//     expect(targets).toHaveLength(1);
//     expect(targets[0]?.asn).toBe("AS63949");
//   });

//   test("guarda WHOIS parseado y raw asociado al dominio raíz", async () => {
//     const scanId = await repo.createScan(1, 100, "nmap.org");

//     await repo.saveUpdateByWebhook(
//       scanId,
//       {
//         host: "mailgate.nmap.org",
//         ip: "50.116.1.184",
//         url: "https://mailgate.nmap.org",
//         status_code: 200,
//         title: "ok",
//         webserver: "Apache",
//         cdn: 0,
//         whois: {
//           registrar: "Example Registrar",
//           creationDate: "2020-01-01",
//           expirationDate: "2030-01-01",
//           nameServers: ["ns1.example.net"],
//           status: [],
//           emails: "admin@example.net",
//           raw: "raw whois payload",
//         },
//         whois_raw: "raw whois payload",
//       } as any,
//       1,
//       200,
//       true,
//     );

//     const target = db.prepare("SELECT root_domain, whois_raw FROM targets WHERE host = ?").get("mailgate.nmap.org") as any;
//     const whois = db.prepare("SELECT * FROM whois_data WHERE root_domain = ?").get("nmap.org") as any;
//     expect(target.root_domain).toBe("nmap.org");
//     expect(target.whois_raw).toBe("raw whois payload");
//     expect(whois.registrar).toBe("Example Registrar");
//     expect(JSON.parse(whois.nameServers)).toEqual(["ns1.example.net"]);
//     expect(whois.raw).toBe("raw whois payload");
//   });

//   test("Debe parametrizar adecuadamente búsquedas por target y tenant", async () => {
//     const scanId = await repo.createScan(1, 100, "example.com");
//     const sqliTarget = "' OR '1'='1";

//     const res = await repo.findLastScanByTarget(sqliTarget, 1);
//     expect(res).toBeNull();
//   });
// });

// describe("Auditoría Anti-SQL Injection - Repositorios SQLite", () => {
//   let db: Database;
//   let scanRepo: SQLiteScanRepository;

//   beforeEach(() => {
//     db = new Database(":memory:");

//     // Schema mínimo para verificar ejecución de consultas
//     db.run(`
//       CREATE TABLE scans (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         tenant_id INTEGER,
//         organization_id INTEGER,
//         target_root TEXT,
//         created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
//         status TEXT
//       );
//       CREATE TABLE targets (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         scan_id INTEGER,
//         host TEXT,
//         ip TEXT,
//         url TEXT,
//         status_code INTEGER,
//         title TEXT,
//         webserver TEXT,
//         cdn INTEGER,
//         priority INTEGER,
//         app_status INTEGER,
//         is_server_trustful INTEGER,
//         hsts INTEGER, csp INTEGER, xfo INTEGER, nosniff INTEGER,
//         scan_status TEXT,
//         root_domain TEXT
//       );
//     `);

//     scanRepo = new SQLiteScanRepository(db);
//   });

//   afterEach(() => {
//     db.close();
//   });

//   test("`findLastScanByTarget` debe escapar secuencias 'OR 1=1' y aislar por Tenant", async () => {
//     // Insertamos un escaneo legítimo para Tenant 1
//     await scanRepo.createScan(1, 10, "empresa.com");

//     // Intento de bypass de Tenant usando SQL Injection
//     const sqliPayload = "empresa.com' OR '1'='1";
//     const result = await scanRepo.findLastScanByTarget(sqliPayload, 2); // Tenant 2 intentando leer datos de Tenant 1

//     // Debe retornar null porque el target 'empresa.com\' OR \'1\'=\'1' no existe y el tenant_id es 2
//     expect(result).toBeNull();
//   });

//   test("`saveUpdateByWebhook` debe insertar payloads maliciosos como texto plano sin ejecutar DDL/DML", async () => {
//     const scanId = await scanRepo.createScan(1, 10, "target.com");

//     const payloadInyeccion = {
//       host: "sub.target.com'; DROP TABLE targets; --",
//       ip: "10.0.0.1",
//       url: "https://sub.target.com",
//       status_code: 200,
//       title: "'; DELETE FROM scans; --",
//       webserver: "nginx' UNION SELECT 1,2,3 --"
//     };

//     const targetId = await scanRepo.saveUpdateByWebhook(scanId, payloadInyeccion as any, 1, 200, true);
//     expect(targetId).toBeGreaterThan(0);

//     // Verificamos que la tabla 'targets' siga existiendo e intacta
//     const targetsCount = db.prepare("SELECT COUNT(*) as total FROM targets").get() as { total: number };
//     expect(targetsCount.total).toBe(1);

//     // Verificamos que el string se guardó tal cual, escapado
//     const targetRow = db.prepare("SELECT host, title FROM targets WHERE scan_id = ?").get(scanId) as any;
//     expect(targetRow.host).toBe("sub.target.com'; DROP TABLE targets; --");
//   });
// });
