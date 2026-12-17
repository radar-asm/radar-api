import type { PostgresScanRepository } from "../scanner/repository";
import type { DeltaFilters } from "./deltaContract";
import { buildDeltaSummary } from "./deltaSummary";
import type { DeltaInfrastructureSummary } from "./deltaSummary";
import type { DeltaHistoryWindow } from "./deltaHistoryPeriod";
import { toUtcDatabaseTimestamp } from "./deltaHistoryPeriod";
import type { DeltaChange, DeltaTargetSnapshot, PostgresDeltaRepository } from "./deltaRepositorio";

const canonicalize = (value: unknown): unknown => {
  if (Array.isArray(value)) {
    return value
      .map(canonicalize)
      .sort((left, right) =>
        String(JSON.stringify(left)).localeCompare(String(JSON.stringify(right))),
      );
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, nestedValue]) => [key, canonicalize(nestedValue)] as const),
    );
  }
  return value;
};

const toComparableValue = (raw: unknown): string => {
  if (raw === null || raw === undefined) return "";
  if (typeof raw === "string" || typeof raw === "number" || typeof raw === "boolean") {
    return String(raw).trim();
  }
  return JSON.stringify(canonicalize(raw)) ?? "";
};

const TARGET_FIELDS = [
  "ip",
  "status_code",
  "webserver",
  "app_status",
  "title",
  "cdn",
  "infra_type",
  "hsts",
  "csp",
  "xfo",
  "nosniff",
] as const;

const INFRASTRUCTURE_FIELDS = [
  "asn",
  "asn_owner",
  "country",
  "iscloud",
  "isproxy",
  "hosting",
  "org",
  "asname",
  "region",
  "reverse",
] as const;

const PHASE_THREE_FIELDS = ["ports", "http_stack", "vulnerabilities"] as const;

type FilteredDeltaChange = {
  host: string;
  changeType: number;
  field: string | null;
  oldValue: string | null;
  newValue: string | null;
  createdAt: string;
};

function isPhaseTwoAvailable(target: DeltaTargetSnapshot): boolean {
  return Number(target.analysis_phase ?? 0) >= 2 && target.analysis_state !== "failed";
}

function isPhaseThreeComplete(target: DeltaTargetSnapshot): boolean {
  return Number(target.analysis_phase ?? 0) >= 3 && target.analysis_state === "complete";
}

export function computeTargetChanges(
  currentTargets: DeltaTargetSnapshot[],
  previousTargets: DeltaTargetSnapshot[],
  allowRemovedHosts = true,
): DeltaChange[] {
  const currentMap = new Map(currentTargets.map((target) => [target.host, target]));
  const previousMap = new Map(previousTargets.map((target) => [target.host, target]));
  const changes: DeltaChange[] = [];

  for (const [host, currentTarget] of currentMap.entries()) {
    const previousTarget = previousMap.get(host);
    if (!previousTarget) {
      changes.push({ host, changeType: 1, field: null, oldValue: null, newValue: null });
      continue;
    }

    if (isPhaseTwoAvailable(currentTarget) && isPhaseTwoAvailable(previousTarget)) {
      for (const field of TARGET_FIELDS) {
        const oldValue = toComparableValue(previousTarget[field]);
        const newValue = toComparableValue(currentTarget[field]);

        if (oldValue !== newValue) {
          changes.push({ host, changeType: 3, field, oldValue, newValue });
        }
      }
    }

    for (const field of INFRASTRUCTURE_FIELDS) {
      const oldValue = toComparableValue(previousTarget[field]);
      const newValue = toComparableValue(currentTarget[field]);

      if (oldValue !== "" && newValue !== "" && oldValue !== newValue) {
        changes.push({ host, changeType: 3, field, oldValue, newValue });
      }
    }

    // Ports and detected technologies are only comparable when both scans completed phase 3.
    // An unexecuted or failed phase is missing evidence, not evidence of removal.
    if (isPhaseThreeComplete(currentTarget) && isPhaseThreeComplete(previousTarget)) {
      for (const field of PHASE_THREE_FIELDS) {
        const oldValue = toComparableValue(previousTarget[field] ?? []);
        const newValue = toComparableValue(currentTarget[field] ?? []);

        if (oldValue !== newValue) {
          changes.push({ host, changeType: 3, field, oldValue, newValue });
        }
      }
    }
  }

  if (allowRemovedHosts) {
    for (const host of previousMap.keys()) {
      if (!currentMap.has(host)) {
        changes.push({ host, changeType: 2, field: null, oldValue: null, newValue: null });
      }
    }
  }

  return changes;
}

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
   * - CÓMO: Selecciona el scan previo del mismo target, compara observaciones normalizadas y reemplaza resultados duplicados de la ejecución actual.
   * - PARA QUÉ: Expone cambios relevantes al usuario sin confundirlos con ruido de persistencia, fases no ejecutadas o reintentos del webhook.
   */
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

    const currentSnapshotIsComplete =
      currentTargets.length > 0 && currentTargets.every((target) => target.scan_status === "DONE");
    const previousTargets = await this.deltaRepository.getTargetsForScan(previousScanId);
    const changes = computeTargetChanges(
      currentTargets,
      previousTargets,
      currentSnapshotIsComplete,
    );

    await this.deltaRepository.saveChangesForScan(currentScanId, changes);
    console.info(
      `[DELTA ENGINE] Sincronización de deltas completada con éxito para el Scan ID: ${currentScanId}`,
    );
  }

  async getFilteredChanges(
    currentId: number,
    _previousId: number | undefined,
    filters: DeltaFilters | undefined,
    tenantId: number,
    userId: number,
  ): Promise<FilteredDeltaChange[] | null> {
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
    window: DeltaHistoryWindow = {
      period: "week",
      from: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000),
      to: new Date(),
    },
  ): Promise<
    Array<{
      id: number;
      createdAt: Date;
      added: number;
      removed: number;
      mutated: number;
    }>
  > {
    const history = await this.scanRepository.getRecentScansHistory(
      tenantId,
      userId,
      targetRoot,
      window.from ? toUtcDatabaseTimestamp(window.from) : null,
      window.to ? toUtcDatabaseTimestamp(window.to) : null,
    );
    return window.period === "last_scan" ? history.slice(0, 1) : history;
  }

  async getInfrastructureSummary(
    organizationId: number,
    tenantId: number,
    userId: number,
    window: DeltaHistoryWindow,
  ): Promise<{
    summary: DeltaInfrastructureSummary;
    selectedScanId: number | null;
  } | null> {
    const summary = await this.deltaRepository.getInfrastructureSummary(
      organizationId,
      tenantId,
      userId,
      window,
    );
    return summary
      ? {
          summary: buildDeltaSummary(summary),
          selectedScanId: summary.selectedScanId,
        }
      : null;
  }
}
