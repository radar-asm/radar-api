import type { PostgresScanRepository } from "../scanner/repository";
import type { DeltaFilters } from "./deltaContract";
import { buildDeltaSummary } from "./deltaSummary";
import type { DeltaInfrastructureSummary } from "./deltaSummary";
import type { DeltaChange, DeltaTargetSnapshot, PostgresDeltaRepository } from "./deltaRepositorio";

const toComparableValue = (raw: unknown): string => {
  if (raw === null || raw === undefined) return "";
  if (typeof raw === "string" || typeof raw === "number" || typeof raw === "boolean") {
    return String(raw).trim();
  }
  return JSON.stringify(raw).trim();
};
export class DeltaEngineService {
  constructor(
    private scanRepository: PostgresScanRepository,
    private deltaRepository: PostgresDeltaRepository,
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
    const scanInfo = await this.deltaRepository.getScanInfo(currentScanId);

    if (!scanInfo || !scanInfo.targetRoot) {
      console.error(
        `[DELTA ENGINE ERROR] No se pudo encontrar el target_root para el Scan ID: ${currentScanId}`,
      );
      return;
    }

    const targetRoot = scanInfo.targetRoot;
    console.warn(
      `[DELTA ENGINE] Calculando diferencias para ${targetRoot} (Scan: ${currentScanId})`,
    );

    const previousScanId = await this.deltaRepository.getPreviousScanId(scanInfo, currentScanId);
    const currentTargets = await this.deltaRepository.getTargetsForScan(currentScanId);

    // Si no hay escaneo anterior, todo el universo actual es ADDED (1)
    if (previousScanId === null) {
      console.warn(
        `[DELTA ENGINE] Primer escaneo histórico para ${targetRoot}. Indexando estado inicial.`,
      );
      await this.deltaRepository.saveChangesForScan(
        currentScanId,
        currentTargets.map(
          (target): DeltaChange => ({
            host: target.host,
            changeType: 1,
            field: null,
            oldValue: null,
            newValue: null,
          }),
        ),
      );
      return;
    }

    const currentMap = this.toTargetMap(currentTargets);
    const prevMap = this.toTargetMap(await this.deltaRepository.getTargetsForScan(previousScanId));

    const criticalFields = ["ip", "status_code", "webserver", "app_status", "title"];
    const changes: DeltaChange[] = [];

    for (const [host, currentTarget] of currentMap.entries()) {
      const previousTarget = prevMap.get(host);
      if (!previousTarget) {
        changes.push({ host, changeType: 1, field: null, oldValue: null, newValue: null });
        continue;
      }

      for (const field of criticalFields) {
        const oldValue = toComparableValue(previousTarget[field]);
        const newValue = toComparableValue(currentTarget[field]);

        if ((oldValue !== "" || newValue !== "") && oldValue !== newValue) {
          changes.push({ host, changeType: 3, field, oldValue, newValue });
        }
      }
    }

    for (const host of prevMap.keys()) {
      if (!currentMap.has(host)) {
        changes.push({ host, changeType: 2, field: null, oldValue: null, newValue: null });
      }
    }

    await this.deltaRepository.saveChangesForScan(currentScanId, changes);
    console.info(
      `[DELTA ENGINE] Sincronización de deltas completada con éxito para el Scan ID: ${currentScanId}`,
    );
  }

  private toTargetMap(targets: DeltaTargetSnapshot[]): Map<string, DeltaTargetSnapshot> {
    return new Map(targets.map((target): [string, DeltaTargetSnapshot] => [target.host, target]));
  }

  async getFilteredChanges(
    currentId: number,
    _previousId: number | undefined,
    filters: DeltaFilters | undefined,
    tenantId: number,
    userId: number,
  ): Promise<Array<{
    host: string;
    changeType: number;
    field: string | null;
    oldValue: string | null;
    newValue: string | null;
    createdAt: string;
  }> | null> {
    const scanTenantId = await this.scanRepository.getAccessibleScanTenantId(
      currentId,
      tenantId,
      userId,
    );
    if (scanTenantId === null) return null;
    return this.deltaRepository.getFilteredChanges(currentId, filters);
  }
  async getLastsChanges(
    tenantId: number,
    userId: number,
    targetRoot: string,
  ): Promise<
    Array<{
      id: number;
      createdAt: Date;
      added: number;
      removed: number;
      mutated: number;
    }>
  > {
    const res = await this.scanRepository.getRecentScansHistory(tenantId, userId, targetRoot);
    return res;
  }
  async getInfrastructureSummary(
    organizationId: number,
    tenantId: number,
    userId: number,
  ): Promise<DeltaInfrastructureSummary | null> {
    const summary = await this.deltaRepository.getInfrastructureSummary(
      organizationId,
      tenantId,
      userId,
    );
    return summary ? buildDeltaSummary(summary) : null;
  }

}
