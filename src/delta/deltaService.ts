import { SQLiteScanRepository } from "../scanner/repository";
import type { DeltaFilters } from "./deltaContract";
import type { GlobalAnalyticsDTO, SQLiteDeltaRepository } from "./deltaRepositorio";

export class DeltaEngineService {
  constructor(
    private scanRepository: SQLiteScanRepository,
    private deltaRepository: SQLiteDeltaRepository,
  ) {}

  /**
   * Compara el scan actual con el anterior y registra altas, bajas y mutaciones.
   *
   * @description
   * - QUÉ: Representa la evolución temporal de los activos descubiertos por el Radar.
   * - CÓMO: Selecciona el scan previo del mismo target, compara campos críticos y reemplaza resultados duplicados de la ejecución actual.
   * - PARA QUÉ: Expone cambios relevantes al usuario sin confundirlos con ruido de persistencia o reintentos del webhook.
   */
  // disparado por el webhook para trackear cambios
  async computeDelta(currentScanId: number): Promise<void> {
    const scanInfo = this.scanRepository["db"]
      .query(`SELECT target_root, tenant_id FROM scans WHERE id = ?`)
      .get(currentScanId) as { target_root: string; tenant_id: number } | null;

    if (!scanInfo || !scanInfo.target_root) {
      console.error(
        `[DELTA ENGINE ERROR] No se pudo encontrar el target_root para el Scan ID: ${currentScanId}`,
      );
      return;
    }

    const targetRoot = scanInfo.target_root;
    console.warn(
      `[DELTA ENGINE] Calculando diferencias para ${targetRoot} (Scan: ${currentScanId})`,
    );

    // 1. BLINDAJE DE IDEMPOTENCIA: Limpiamos ejecuciones duplicadas de este mismo scan
    this.scanRepository["db"]
      .prepare("DELETE FROM scan_changes WHERE scan_id = ?")
      .run(currentScanId);

    const prevScan = this.scanRepository["db"]
      .query(
        `SELECT id FROM scans
         WHERE target_root = $target AND tenant_id = $tenantId
           AND id < $currentId AND status = 'completed'
         ORDER BY created_at DESC LIMIT 1`,
      )
      .get({
        $target: targetRoot,
        $tenantId: scanInfo.tenant_id,
        $currentId: currentScanId,
      }) as { id: number } | null;

    // Si no hay escaneo anterior, todo el universo actual es ADDED (1)
    if (!prevScan) {
      console.warn(
        `[DELTA ENGINE] Primer escaneo histórico para ${targetRoot}. Indexando estado inicial.`,
      );
      const currentTargets = this.scanRepository["db"]
        .query("SELECT host FROM targets WHERE scan_id = ?")
        .all(currentScanId) as { host: string }[];

      const tx = this.scanRepository["db"].transaction((): void => {
        const stmt = this.scanRepository["db"].prepare(
          "INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value) VALUES (?, ?, 1, NULL, NULL, NULL)",
        );
        for (const target of currentTargets) {
          stmt.run(currentScanId, target.host);
        }
      });
      tx();
      return;
    }

    const prevScanId = prevScan.id;

    const currentMap = new Map<string, Record<string, unknown>>();
    const prevMap = new Map<string, Record<string, unknown>>();

    // Forzamos la lectura explícita de campos para evitar descalces por SELECT *
    const targetFields = ["host", "ip", "status_code", "webserver", "app_status", "title"];
    const queryStr = `SELECT ${targetFields.join(", ")} FROM targets WHERE scan_id = ?`;

    (this.scanRepository["db"].query(queryStr).all(currentScanId) as { host: string }[]).forEach(
      (t): Map<string, Record<string, unknown>> => currentMap.set(t.host, t),
    );

    (this.scanRepository["db"].query(queryStr).all(prevScanId) as { host: string }[]).forEach(
      (t): Map<string, Record<string, unknown>> => prevMap.set(t.host, t),
    );

    const criticalFields = ["ip", "status_code", "webserver", "app_status", "title"];

    const tx = this.scanRepository["db"].transaction((): void => {
      // ANALISIS: Altas y Mutaciones
      for (const [host, currentTarget] of currentMap.entries()) {
        const prevTarget = prevMap.get(host);

        // CASO A: El host no existía en absoluto -> HOST_ADDED (1)
        if (!prevTarget) {
          this.scanRepository["db"]
            .prepare(
              "INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value) VALUES (?, ?, 1, NULL, NULL, NULL)",
            )
            .run(currentScanId, host);
          continue;
        }

        // CASO B: El host ya existía, evaluamos mutaciones de campos críticos -> MUTATION (3)
        for (const field of criticalFields) {
          // Normalización estricta: si es null o undefined, tratamos como string vacío para comparar consistencia
          const oldRaw = prevTarget[field];
          const newRaw = currentTarget[field];

          const oldVal = oldRaw !== null && oldRaw !== undefined ? String(oldRaw).trim() : "";
          const newVal = newRaw !== null && newRaw !== undefined ? String(newRaw).trim() : "";

          // Si ambos terminan vacíos, no hay cambio real (ej: null vs "")
          if (oldVal === "" && newVal === "") continue;

          if (oldVal !== newVal) {
            this.scanRepository["db"]
              .prepare(
                `
              INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value)
              VALUES (?, ?, 3, ?, ?, ?)
            `,
              )
              .run(currentScanId, host, field, oldVal, newVal);
          }
        }
      }

      // ANALISIS: Bajas -> HOST_REMOVED (2)
      for (const host of prevMap.keys()) {
        if (!currentMap.has(host)) {
          this.scanRepository["db"]
            .prepare(
              "INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value) VALUES (?, ?, 2, NULL, NULL, NULL)",
            )
            .run(currentScanId, host);
        }
      }
    });

    tx();
    console.info(
      `[DELTA ENGINE] Sincronización de deltas completada con éxito para el Scan ID: ${currentScanId}`,
    );
  }

  async getFilteredChanges(
    currentId: number,
    _previousId: number | undefined,
    filters?: DeltaFilters,
  ): Promise<
    Array<{
      host: string;
      changeType: number;
      field: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>
  > {
    let query = `
    SELECT host, change_type as changeType, field_changed as field, old_value as oldValue, new_value as newValue, created_at as createdAt
    FROM scan_changes
    WHERE scan_id = ?
  `;
    const params: Array<number | string> = [currentId];

    if (filters) {
      if (filters.app_status && filters.app_status.length > 0) {
        query += ` AND (field_changed = 'app_status' AND new_value IN (${filters.app_status.map((): string => "?").join(",")}))`;
        params.push(...filters.app_status.map(String));
      }

      if (filters.webservers && filters.webservers.length > 0) {
        query += ` AND (field_changed = 'webserver' AND new_value IN (${filters.webservers.map((): string => "?").join(",")}))`;
        params.push(...filters.webservers.map(String));
      }
    }

    query += " ORDER BY id ASC";

    return this.scanRepository["db"].prepare(query).all(...params) as Array<{
      host: string;
      changeType: number;
      field: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>;
  }
  async getLastsChanges(
    tenantId: number,
    targetRoot: string,
  ): Promise<
    Array<{
      id: number;
      createdAt: string;
      added: number;
      removed: number;
      mutated: number;
    }>
  > {
    const res = await this.scanRepository.getRecentScansHistory(tenantId, targetRoot);
    return res;
  }
  async getDeltaGlobalAnalytics(): Promise<GlobalAnalyticsDTO> {
    const res = await this.deltaRepository.getDeltaGlobalAnalytics();
    return res;
  }
}
