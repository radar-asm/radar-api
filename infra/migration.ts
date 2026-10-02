import { Database } from "bun:sqlite";
import { closedSchemaTables } from "./schema";

export class DatabaseMigrator {
  constructor(private db: Database) { }

  public runAll() {
    console.log("[DB] Iniciando ciclo de verificación de infraestructura estática...");
    this.ensureClosedSchema();
    this.ensureScansHasUserId();
    this.ensureTargetAnalysisColumns();
    this.ensureInfrastructureEnrichmentColumns();
    this.ensureHttpAttemptsTable();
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
      "tenants",
      "organizations",
      "tenant_organizations",
      "users",
      "scans",
      "infrastructure",
      "whois_data",
      "targets",
      "ports",
      "http_stack",
      "http_attempts",
      "scan_changes",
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

  private ensureHttpAttemptsTable(): void {
    try {
      this.db.transaction((): void => {
        this.db.run(`
          CREATE TABLE IF NOT EXISTS http_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id INTEGER NOT NULL,
            ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
            kind TEXT NOT NULL CHECK (kind IN ('baseline', 'header_probe')),
            method TEXT NOT NULL,
            request_header TEXT,
            status_code INTEGER,
            size_bytes INTEGER CHECK (size_bytes IS NULL OR size_bytes >= 0),
            size_complete INTEGER CHECK (size_complete IS NULL OR size_complete IN (0, 1)),
            error TEXT,
            attempted_at TEXT NOT NULL,
            UNIQUE(target_id, ordinal),
            FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
          );
          CREATE INDEX IF NOT EXISTS idx_http_attempts_target_id ON http_attempts(target_id);
        `);
      })();
      console.log("[DB MIGRATION] Tabla 'http_attempts' verificada.");
    } catch (error) {
      console.error("[DB MIGRATION] No se pudo crear 'http_attempts':", error);
    }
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

  private ensureTargetAnalysisColumns() {
    const columns = [
      ["action", "INTEGER DEFAULT 0"],
      ["whois_raw", "TEXT"],
      ["ip_api_enriched", "INTEGER DEFAULT 0"],
      ["ip_api_enriched_at", "DATETIME"],
      ["analysis_phase", "INTEGER DEFAULT 0"],
      ["analysis_state", "TEXT DEFAULT 'partial'"],
      ["analysis_confidence", "TEXT DEFAULT 'low'"],
      ["evidence_json", "TEXT"],
    ] as const;

    try {
      const existing = this.db
        .prepare("PRAGMA table_info(targets);")
        .all() as { name: string }[];
      const existingNames = new Set(existing.map((column) => column.name));

      for (const [name, definition] of columns) {
        if (!existingNames.has(name)) {
          this.db.run(`ALTER TABLE targets ADD COLUMN ${name} ${definition};`);
          console.log(`[DB MIGRATION] Columna '${name}' añadida en 'targets'.`);
        }
      }
    } catch (error) {
      console.error("[DB MIGRATION] No se pudieron añadir columnas de análisis:", error);
    }
  }

  private ensureInfrastructureEnrichmentColumns() {
    const columns = [
      ["ip_api_enriched", "INTEGER DEFAULT 0"],
      ["ip_api_enriched_at", "DATETIME"],
    ] as const;

    try {
      const existing = this.db
        .prepare("PRAGMA table_info(infrastructure);")
        .all() as { name: string }[];
      const existingNames = new Set(existing.map((column) => column.name));

      for (const [name, definition] of columns) {
        if (!existingNames.has(name)) {
          this.db.run(`ALTER TABLE infrastructure ADD COLUMN ${name} ${definition};`);
          console.log(`[DB MIGRATION] Columna '${name}' añadida en 'infrastructure'.`);
        }
      }
    } catch (error) {
      console.error("[DB MIGRATION] No se pudieron añadir columnas de enriquecimiento IP:", error);
    }
  }
}
