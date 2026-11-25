// import { afterEach, beforeEach, describe, expect, test } from "bun:test";
// import { Database } from "bun:sqlite";
// import { DeltaEngineService } from "../../src/delta/deltaService";
// import { SQLiteScanRepository } from "../../src/scanner/repository";

// describe("DeltaEngineService snapshot classification", () => {
//   let db: Database;
//   let scanRepository: SQLiteScanRepository;
//   let deltaService: DeltaEngineService;

//   beforeEach(() => {
//     db = new Database(":memory:");
//     db.exec(`
//       CREATE TABLE scans (
//         id INTEGER PRIMARY KEY,
//         tenant_id INTEGER NOT NULL,
//         target_root TEXT NOT NULL,
//         created_at TEXT NOT NULL,
//         status TEXT NOT NULL
//       );
//       CREATE TABLE targets (
//         id INTEGER PRIMARY KEY,
//         scan_id INTEGER NOT NULL,
//         host TEXT NOT NULL,
//         ip TEXT,
//         status_code INTEGER,
//         webserver TEXT,
//         app_status INTEGER,
//         title TEXT
//       );
//       CREATE TABLE infrastructure (scan_id INTEGER, ip TEXT);
//       CREATE TABLE scan_changes (
//         id INTEGER PRIMARY KEY AUTOINCREMENT,
//         scan_id INTEGER NOT NULL,
//         host TEXT NOT NULL,
//         change_type INTEGER NOT NULL,
//         field_changed TEXT,
//         old_value TEXT,
//         new_value TEXT,
//         created_at TEXT DEFAULT CURRENT_TIMESTAMP
//       );
//     `);

//     scanRepository = new SQLiteScanRepository(db);
//     deltaService = new DeltaEngineService(scanRepository, new SQLiteDeltaRepository(db));
//   });

//   afterEach(() => db.close());

//   test("marks the first snapshot as added, then distinguishes new, changed, and missing hosts", async () => {
//     db.exec(`
//       INSERT INTO scans VALUES (1, 10, 'example.com', '2026-10-01T10:00:00Z', 'completed');
//       INSERT INTO scans VALUES (2, 10, 'example.com', '2026-10-02T10:00:00Z', 'completed');
//       INSERT INTO targets (scan_id, host, ip, status_code, webserver, app_status, title) VALUES
//         (1, 'shared.example.com', '192.0.2.1', 200, 'nginx', 200, 'Original'),
//         (1, 'removed.example.com', '192.0.2.2', 200, 'apache', 200, 'Removed'),
//         (2, 'shared.example.com', '192.0.2.1', 200, 'nginx', 200, 'Changed'),
//         (2, 'new.example.com', '192.0.2.3', 201, 'caddy', 201, 'New');
//     `);

//     await deltaService.computeDelta(1);
//     const initialChanges = db
//       .prepare("SELECT host, change_type as changeType FROM scan_changes WHERE scan_id = 1")
//       .all() as Array<{ host: string; changeType: number }>;
//     expect(initialChanges).toEqual([
//       { host: "shared.example.com", changeType: 1 },
//       { host: "removed.example.com", changeType: 1 },
//     ]);

//     await deltaService.computeDelta(2);
//     const changes = db
//       .prepare(
//         "SELECT host, change_type as changeType, field_changed as field FROM scan_changes WHERE scan_id = 2 ORDER BY host, field",
//       )
//       .all() as Array<{ host: string; changeType: number; field: string | null }>;

//     expect(changes).toEqual([
//       { host: "new.example.com", changeType: 1, field: null },
//       { host: "removed.example.com", changeType: 2, field: null },
//       { host: "shared.example.com", changeType: 3, field: "title" },
//     ]);
//   });

//   test("does not use another tenant's scan as the previous snapshot", async () => {
//     db.exec(`
//       INSERT INTO scans VALUES (1, 20, 'example.com', '2026-10-01T10:00:00Z', 'completed');
//       INSERT INTO scans VALUES (2, 10, 'example.com', '2026-10-02T10:00:00Z', 'completed');
//       INSERT INTO targets (scan_id, host, ip, status_code, webserver, app_status, title) VALUES
//         (1, 'app.example.com', '192.0.2.1', 200, 'nginx', 200, 'Tenant 20'),
//         (2, 'app.example.com', '192.0.2.1', 200, 'nginx', 200, 'Tenant 10');
//     `);

//     await deltaService.computeDelta(2);
//     const changes = db
//       .prepare("SELECT change_type as changeType FROM scan_changes WHERE scan_id = 2")
//       .all() as Array<{ changeType: number }>;

//     expect(changes).toEqual([{ changeType: 1 }]);
//   });
// });
