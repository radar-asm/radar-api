import { Database } from "bun:sqlite";
import { closedSchemaTables } from "./schema";

export class DatabaseMigrator {
  constructor(private db: Database) { }

  public runAll() {
    console.log("[DB] Iniciando ciclo de verificación de infraestructura estática...");
    this.ensureClosedSchema();
    this.ensureScansHasUserId();
    this.inspectAllTables();
  }

  private ensureClosedSchema() {
    try {
      // 🚀 EN LUGAR DEL LOOP CON SPLIT: Ejecutamos el bloque entero de forma nativa.
      // Al meterlo en una transacción directa, si hay un error real de sintaxis saltará al catch.
      this.db.transaction(() => {
        this.db.run(closedSchemaTables);
      })();

      console.log("[DB] Infraestructura corporativa verificada y levantada con éxito.");
    } catch (e) {
      console.error("[DB ERROR] Error crítico al levantar la infraestructura base:", e);
    }
  }

  private inspectAllTables() {
    const tables = [
      "tenants", "organizations", "tenant_organizations", "users", "scans",
      "infrastructure", "whois_data", "targets", "ports", "http_stack", "scan_changes"
    ];

    console.log("\n====== [ REPORTE DE INFRAESTRUCTURA FÍSICA ] ======");
    tables.forEach((tableName) => {
      try {
        const rows = this.db.prepare(`PRAGMA table_info(${tableName});`).all() as { name: string; type: string }[];
        console.log(`\n📋 TABLA: '${tableName}'`);
        if (rows.length === 0) {
          console.log("  [!] La tabla no se pudo leer o no fue creada.");
        }
        rows.forEach((col) => console.log(`  - ${col.name} (${col.type})`));
      } catch (e) {
        console.error(`  Error leyendo metadatos de ${tableName}:`, e);
      }
    });
    console.log("\n==================================================\n");
  }

  private ensureScansHasUserId() {
    try {
      const cols = this.db.prepare("PRAGMA table_info(scans);").all() as { name: string }[];
      const hasUserId = cols.some((c) => c.name === "user_id");
      if (!hasUserId) {
        console.log("[DB MIGRATION] Columna 'user_id' ausente en 'scans'. Aplicando ALTER TABLE...");
        try {
          this.db.transaction(() => {
            this.db.run("ALTER TABLE scans ADD COLUMN user_id INTEGER;");
          })();
          console.log("[DB MIGRATION] Columna 'user_id' añadida correctamente.");
        } catch (err) {
          console.error("[DB MIGRATION] Error al añadir columna 'user_id':", err);
        }
      } else {
        console.log("[DB MIGRATION] Columna 'user_id' ya existe en 'scans'.");
      }
    } catch (e) {
      console.error("[DB MIGRATION] No se pudo comprobar la estructura de 'scans':", e);
    }
  }
}
