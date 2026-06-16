import { Database } from "bun:sqlite";
import { closedSchemaTables } from "./schema"; 
export class DatabaseMigrator {
  constructor(private db: Database) {}

  public runAll() {
    console.log("[DB] Iniciando ciclo de verificación de infraestructura...");
    this.ensureClosedSchema();
    this.initSchema();
    this.inspectAllTables();
  }

  private ensureClosedSchema() {
    try {
      const statements = closedSchemaTables
        .split(";")
        .map((q) => q.trim())
        .filter((q) => q.length > 0);

      for (const statement of statements) {
        this.db.run(statement);
      }
      console.log("[DB] Infraestructura corporativa multitenant verificada con éxito.");
    } catch (e) {
      console.error("[DB ERROR] No se pudo crear la infraestructura base:", e);
    }
  }

  private initSchema() {
    const targetAnalyticsColumns = [
      { name: "priority", type: "INTEGER DEFAULT 0" },
      { name: "app_status", type: "INTEGER DEFAULT 0" },
      { name: "is_server_trustful", type: "INTEGER DEFAULT 1" },
    ];

    const infraOsintColumns = [
      { name: "org", type: "TEXT" },
      { name: "asname", type: "TEXT" },
      { name: "region", type: "TEXT" },
      { name: "hosting", type: "INTEGER DEFAULT 0" },
      { name: "isCloud", type: "INTEGER DEFAULT 0" },
      { name: "isProxy", type: "INTEGER DEFAULT 0" },
      { name: "reverse", type: "TEXT" },
    ];

    try {
      // Migración TARGETS
      const existingTargets = this.db.prepare("PRAGMA table_info(targets);").all() as { name: string }[];
      const targetsSet = new Set(existingTargets.map((col) => col.name.toLowerCase()));

      targetAnalyticsColumns.forEach((col) => {
        if (!targetsSet.has(col.name.toLowerCase())) {
          this.db.run(`ALTER TABLE targets ADD COLUMN "${col.name}" ${col.type};`);
          console.log(`[DB MIGRATION] Métrica analítica acoplada a targets: ${col.name}`);
        }
      });

      // Migración INFRASTRUCTURE
      const existingInfra = this.db.prepare("PRAGMA table_info(infrastructure);").all() as { name: string }[];
      const infraSet = new Set(existingInfra.map((col) => col.name.toLowerCase()));

      infraOsintColumns.forEach((col) => {
        if (!infraSet.has(col.name.toLowerCase())) {
          this.db.run(`ALTER TABLE infrastructure ADD COLUMN "${col.name}" ${col.type};`);
          console.log(`[DB MIGRATION] Campo OSINT acoplado a infrastructure: ${col.name}`);
        }
      });
    } catch (schemaError) {
      console.error("[DB MIGRATION] Error crítico inicializando metadatos analíticos:", schemaError);
    }
  }

  private inspectAllTables() {
    const tables = [
      "infrastructure", "whois_data", "ports", "http_stack", "targets",
      "scan_changes", "tenants", "organizations", "users", "tenant_organizations"
    ];

    tables.forEach((tableName) => {
      try {
        const rows = this.db.prepare(`PRAGMA table_info(${tableName});`).all() as { name: string; type: string }[];
        console.log(`\n📋 COLUMNAS EN '${tableName}':`);
        if (rows.length === 0) {
          console.log("  [!] La tabla está vacía o no existe en este contexto.");
        }
        rows.forEach((col) => console.log(`  - ${col.name} (${col.type})`));
      } catch (e) {
        console.error(`Error leyendo metadatos de ${tableName}:`, e);
      }
    });
    console.log("\n========================================\n");
  }
}
