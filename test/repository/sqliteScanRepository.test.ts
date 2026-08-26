import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { SQLiteScanRepository } from "../../src/scanner/repository"; // Ajustá la ruta según tu estructura

describe("SQLiteScanRepository - SQL Injection & Data Sanitization Audit", () => {
  let db: Database;
  let repo: SQLiteScanRepository;

  beforeEach(() => {
    db = new Database(":memory:");
    
    // Schema mínimo para testing
    db.run(`
      CREATE TABLE scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id INTEGER,
        organization_id INTEGER,
        user_id INTEGER,
        target_root TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        status TEXT
      );
      CREATE TABLE targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        host TEXT,
        ip TEXT,
        url TEXT,
        status_code INTEGER,
        title TEXT,
        webserver TEXT,
        cdn INTEGER,
        priority INTEGER,
        app_status INTEGER,
        is_server_trustful INTEGER,
        hsts INTEGER, csp INTEGER, xfo INTEGER, nosniff INTEGER,
        scan_status TEXT,
        root_domain TEXT
      );
      CREATE TABLE infrastructure (
        scan_id INTEGER,
        ip TEXT,
        asn TEXT,
        asn_owner TEXT,
        org TEXT,
        country TEXT,
        asname TEXT,
        region TEXT,
        hosting INTEGER,
        isCloud INTEGER,
        isProxy INTEGER,
        reverse TEXT,
        last_updated DATETIME,
        PRIMARY KEY(scan_id, ip)
      );
      CREATE TABLE ports (
        target_id INTEGER,
        port INTEGER,
        protocol INTEGER,
        transport INTEGER,
        service TEXT,
        version TEXT
      );
      CREATE TABLE http_stack (
        target_id INTEGER,
        name TEXT,
        version TEXT
      );
    `);

    repo = new SQLiteScanRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  test("Debe neutralizar payloads SQLi en campos string al guardar webhook", async () => {
    const scanId = await repo.createScan(1, 100, "example.com");

    const sqliPayload = "'; DROP TABLE targets; --";
    const maliciousTarget: any = {
      host: `subdomain.${sqliPayload}`,
      ip: "127.0.0.1",
      url: `http://subdomain.${sqliPayload}`,
      status_code: 200,
      title: sqliPayload,
      webserver: sqliPayload,
      cdn: 0,
      open_ports: [
        { port: 80, protocol: 1, transport: 6, service: sqliPayload, version: sqliPayload }
      ],
      http_stack: [
        { name: sqliPayload, version: sqliPayload }
      ]
    };

    // No debe lanzar excepciones de sintaxis SQL
    await expect(
      repo.saveUpdateByWebhook(scanId, maliciousTarget, 1, 200, true)
    ).resolves.toBeUndefined();

    // La tabla targets debe seguir existiendo intacta
    const count = db.prepare("SELECT COUNT(*) as c FROM targets").get() as { c: number };
    expect(count.c).toBe(1);

    // El payload debe haberse guardado como texto literal y no ejecutado
    const targetRow = db.prepare("SELECT title, webserver FROM targets WHERE scan_id = ?").get(scanId) as any;
    expect(targetRow.title).toBe(sqliPayload);
    expect(targetRow.webserver).toBe(sqliPayload);
  });

  test("Debe parametrizar adecuadamente búsquedas por target y tenant", async () => {
    const scanId = await repo.createScan(1, 100, "example.com");
    const sqliTarget = "' OR '1'='1";

    const res = await repo.findLastScanByTarget(sqliTarget, 1);
    expect(res).toBeNull();
  });
});


describe("Auditoría Anti-SQL Injection - Repositorios SQLite", () => {
  let db: Database;
  let scanRepo: SQLiteScanRepository;

  beforeEach(() => {
    db = new Database(":memory:");

    // Schema mínimo para verificar ejecución de consultas
    db.run(`
      CREATE TABLE scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id INTEGER,
        organization_id INTEGER,
        target_root TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        status TEXT
      );
      CREATE TABLE targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        host TEXT,
        ip TEXT,
        url TEXT,
        status_code INTEGER,
        title TEXT,
        webserver TEXT,
        cdn INTEGER,
        priority INTEGER,
        app_status INTEGER,
        is_server_trustful INTEGER,
        hsts INTEGER, csp INTEGER, xfo INTEGER, nosniff INTEGER,
        scan_status TEXT,
        root_domain TEXT
      );
    `);

    scanRepo = new SQLiteScanRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  test("`findLastScanByTarget` debe escapar secuencias 'OR 1=1' y aislar por Tenant", async () => {
    // Insertamos un escaneo legítimo para Tenant 1
    await scanRepo.createScan(1, 10, "empresa.com");

    // Intento de bypass de Tenant usando SQL Injection
    const sqliPayload = "empresa.com' OR '1'='1";
    const result = await scanRepo.findLastScanByTarget(sqliPayload, 2); // Tenant 2 intentando leer datos de Tenant 1

    // Debe retornar null porque el target 'empresa.com\' OR \'1\'=\'1' no existe y el tenant_id es 2
    expect(result).toBeNull();
  });

  test("`saveUpdateByWebhook` debe insertar payloads maliciosos como texto plano sin ejecutar DDL/DML", async () => {
    const scanId = await scanRepo.createScan(1, 10, "target.com");

    const payloadInyeccion = {
      host: "sub.target.com'; DROP TABLE targets; --",
      ip: "10.0.0.1",
      url: "https://sub.target.com",
      status_code: 200,
      title: "'; DELETE FROM scans; --",
      webserver: "nginx' UNION SELECT 1,2,3 --"
    };

    // No debe explotar al ejecutar la inserción
    await expect(
      scanRepo.saveUpdateByWebhook(scanId, payloadInyeccion as any, 1, 200, true)
    ).resolves.toBeUndefined();

    // Verificamos que la tabla 'targets' siga existiendo e intacta
    const targetsCount = db.prepare("SELECT COUNT(*) as total FROM targets").get() as { total: number };
    expect(targetsCount.total).toBe(1);

    // Verificamos que el string se guardó tal cual, escapado
    const targetRow = db.prepare("SELECT host, title FROM targets WHERE scan_id = ?").get(scanId) as any;
    expect(targetRow.host).toBe("sub.target.com'; DROP TABLE targets; --");
  });
});