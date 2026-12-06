import type { EventEmitter } from "nodemailer/lib/xoauth2";
import {
  cveServiceIterator,
  type SeverityType,
  type VulnerabilityRecord,
} from "../../helpers/cveService";
import { AppError, Errors } from "../../helpers/errorHelper";
import { toValidDate } from "../../helpers/toValidDate";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import dispatchScanWorker from "../../infra/scannerWorker";
import { SENSORS } from "../const";
import type { DeltaEngineService } from "../delta/deltaService";
import type { OrganizationService } from "../organizations/service";
import type {
  AnalysisConfidence,
  AnalysisEvidence,
  AnalysisPhase,
  AnalysisState,
  AnalyzedTarget,
  ASNIntel,
  AuthContext,
  BypassAttempRow,
  BypassAttempt,
  FrontendAnalyzedTarget,
  HostDetailInfans,
  OpenPort,
  RadarReport,
  RadarWebhookRequest,
  ScanHostAttempt,
  ScanSummary,
  Technology,
  WhoisIntel,
} from "../types";
import { calculatePriority } from "./domain/heuristics/calculatePriority";
import { refineInfraExposure } from "./domain/heuristics/refineExposure";
import { EMPTY_SCAN_HOST_FILTERS, type ScanHostFilters } from "./domain/scanFilters";
import { buildScanSummary } from "./domain/scanSummary";
import type { HttpAttemptsService } from "./domain/services/httpAttemptsService";
import type { ScanReportPdfService } from "./domain/services/scanReportPdfService";
import { classifyScanWebhookEvent } from "./domain/webhookLifecycle";
import type {
  FinalizationTarget,
  PostgresScanRepository,
  ScanFinalizationJob,
  ScanReportData,
} from "./repository";

const VALID_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]);

function parseJsonArray<T>(raw: string, guard: (item: unknown) => item is T): T[] {
  if (!raw) {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(guard);
  } catch {
    return [];
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}
function isNullableNumber(value: unknown): value is number | null {
  return value === null || (typeof value === "number" && Number.isFinite(value));
}
function isNullableBoolean(value: unknown): value is boolean | null {
  return value === null || typeof value === "boolean";
}
function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}
const EMPTY_EVIDENCE: AnalysisEvidence = {
  dns: false,
  asn: false,
  http: false,
  whois: false,
  nmap: false,
  whatweb: false,
};

function isOpenPort(value: unknown): value is OpenPort {
  if (!isRecord(value)) {
    return false;
  }

  return (
    isFiniteNumber(value.port) &&
    isNullableString(value.service) &&
    isFiniteNumber(value.protocol) &&
    isNullableString(value.version) &&
    isFiniteNumber(value.transport)
  );
}

function isTechnology(value: unknown): value is Technology {
  if (!isRecord(value)) {
    return false;
  }

  return typeof value.name === "string" && isNullableString(value.version);
}
function isBypassAttemptRow(value: unknown): value is BypassAttempRow {
  if (!isRecord(value)) {
    return false;
  }

  return (
    isNullableNumber(value.ordinal) &&
    isNullableString(value.kind) &&
    isNullableString(value.method) &&
    isNullableString(value.requestHeader) &&
    isNullableNumber(value.statusCode) &&
    isNullableNumber(value.sizeBytes) &&
    isNullableBoolean(value.sizeComplete) &&
    isNullableString(value.error) &&
    isNullableString(value.attemptedAt)
  );
}

function isSeverityType(value: unknown): value is SeverityType {
  return typeof value === "string" && VALID_SEVERITIES.has(value);
}

function isVulnerabilityRecord(value: unknown): value is VulnerabilityRecord {
  if (!isRecord(value)) {
    return false;
  }

  return (
    typeof value.cve_id === "string" &&
    isSeverityType(value.severity) &&
    isNullableNumber(value.score) &&
    typeof value.description === "string"
  );
}

function parseEvidence(raw: string | null | undefined): AnalysisEvidence {
  if (!raw) {
    return { ...EMPTY_EVIDENCE };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) {
      return { ...EMPTY_EVIDENCE };
    }
    return {
      dns: typeof parsed.dns === "boolean" ? parsed.dns : false,
      asn: typeof parsed.asn === "boolean" ? parsed.asn : false,
      http: typeof parsed.http === "boolean" ? parsed.http : false,
      whois: typeof parsed.whois === "boolean" ? parsed.whois : false,
      nmap: typeof parsed.nmap === "boolean" ? parsed.nmap : false,
      whatweb: typeof parsed.whatweb === "boolean" ? parsed.whatweb : false,
    };
  } catch {
    return { ...EMPTY_EVIDENCE };
  }
}
export class ScanService {
  private recoveryTimer: NodeJS.Timeout | null = null;
  private recoveryCycleRunning = false;
  private recoveryStartupGraceUntil = 0;
  private webhookQueueRunning = false;
  private webhookQueueRequested = false;

  constructor(
    private scanRepository: PostgresScanRepository,
    private httpAttemptsService: HttpAttemptsService,
    private scanReportPdfService: ScanReportPdfService,
    private organizationService: OrganizationService,
    private deltaService: DeltaEngineService,
    private apiEvents: EventEmitter,
  ) {}

  startScanRecovery(): void {
    if (this.recoveryTimer) return;

    const intervalMs = this.readPositiveIntegerEnv("SCAN_RECOVERY_INTERVAL_MS", 15_000);
    const startupGraceMs = this.readPositiveIntegerEnv("SCAN_RECOVERY_STARTUP_GRACE_MS", 60_000);
    this.recoveryStartupGraceUntil = Date.now() + startupGraceMs;
    console.info(
      `[SCAN RECOVERY] Activado. Intervalo: ${intervalMs}ms; gracia inicial: ${startupGraceMs}ms; timeout sin actividad: ${this.readPositiveIntegerEnv("SCAN_STALE_TIMEOUT_MINUTES", 45)} minutos.`,
    );

    void this.processPendingWebhookEvents();
    void this.runScanRecoveryCycle();
    this.recoveryTimer = setInterval((): void => {
      void this.processPendingWebhookEvents();
      void this.runScanRecoveryCycle();
    }, intervalMs);
    this.recoveryTimer.unref?.();
  }

  stopScanRecovery(): void {
    if (this.recoveryTimer) {
      clearInterval(this.recoveryTimer);
      this.recoveryTimer = null;
    }
  }

  async enqueueWebhookEvent(input: {
    eventId: string;
    tenantId: number;
    organizationId: number;
    scanId: number;
    body: RadarWebhookRequest;
  }): Promise<boolean> {
    return this.scanRepository.enqueueWebhookEvent(input);
  }

  async processPendingWebhookEvents(): Promise<void> {
    this.webhookQueueRequested = true;
    if (this.webhookQueueRunning) return;

    this.webhookQueueRunning = true;
    try {
      while (this.webhookQueueRequested) {
        this.webhookQueueRequested = false;

        while (true) {
          const claimed = await Promise.all(
            Array.from({ length: 4 }, () => this.scanRepository.claimNextWebhookEvent()),
          );
          const jobs = claimed.filter((job) => job !== null);
          if (jobs.length === 0) break;

          await Promise.all(
            jobs.map(async (job) => {
              try {
                const result = await this.handleWebhook({
                  numericOrgId: job.organizationId,
                  numericScanId: job.scanId,
                  numericTenantId: job.tenantId,
                  body: job.body,
                  scanId: job.scanId,
                });
                await this.scanRepository.markWebhookEventProcessed(job.eventId);
                console.info("[WEBHOOK QUEUE] Event processed", {
                  eventId: job.eventId,
                  result,
                });
              } catch (error) {
                const reason = error instanceof Error ? error.message : String(error);
                const permanentFailure = error instanceof AppError && error.statusCode < 500;
                const status = await this.scanRepository.retryWebhookEvent(
                  job.eventId,
                  reason,
                  permanentFailure,
                  5,
                );

                console.error("[WEBHOOK QUEUE] Event processing failed", {
                  eventId: job.eventId,
                  scanId: job.scanId,
                  attempt: job.attempts,
                  status,
                  reason,
                });

                if (status === "failed") {
                  const failureReason = `webhook_event_processing_failed:${job.eventId}`;
                  const marked = await this.scanRepository.markScanFailed(
                    job.scanId,
                    failureReason,
                  );
                  if (marked) {
                    const ownerUserId = await this.getScanOwnerUserId(job.scanId).catch(() => null);
                    this.emitScanFailed(job.scanId, job.tenantId, ownerUserId, failureReason);
                  }
                }
              }
            }),
          );
        }
      }
    } catch (error) {
      console.error("[WEBHOOK QUEUE] Error processing pending events:", error);
    } finally {
      this.webhookQueueRunning = false;
      if (this.webhookQueueRequested) {
        void this.processPendingWebhookEvents();
      }
    }
  }

  private readPositiveIntegerEnv(name: string, fallback: number): number {
    const value = Number(process.env[name]);
    return Number.isSafeInteger(value) && value > 0 ? value : fallback;
  }

  private async runScanRecoveryCycle(): Promise<void> {
    if (this.recoveryCycleRunning) return;
    this.recoveryCycleRunning = true;

    try {
      // Give surviving ECS workers time to reconnect and refresh their heartbeat
      // after an API process restart before declaring their scans abandoned.
      if (Date.now() >= this.recoveryStartupGraceUntil) {
        const staleAfterMinutes = this.readPositiveIntegerEnv("SCAN_STALE_TIMEOUT_MINUTES", 45);
        const staleScans = await this.scanRepository.findStaleRunningScans(staleAfterMinutes);
        for (const staleScan of staleScans) {
          const marked = await this.scanRepository.markScanFailed(
            staleScan.scanId,
            `worker_heartbeat_timeout_${staleAfterMinutes}m`,
          );
          if (marked) {
            console.error(
              `[SCAN RECOVERY] Scan ${staleScan.scanId} marcado failed: sin actividad del worker durante ${staleAfterMinutes} minutos.`,
            );
            this.emitScanFailed(
              staleScan.scanId,
              staleScan.tenantId,
              staleScan.userId,
              `worker_heartbeat_timeout_${staleAfterMinutes}m`,
            );
          }
        }
      }

      // Claim atomically so multiple API instances cannot finalize the same scan.
      const jobs: ScanFinalizationJob[] = [];
      for (let index = 0; index < 2; index += 1) {
        const job = await this.scanRepository.claimNextScanFinalization();
        if (!job) break;
        jobs.push(job);
      }
      await Promise.all(jobs.map((job): Promise<void> => this.processScanFinalization(job)));
    } catch (error) {
      console.error("[SCAN RECOVERY] Error ejecutando el ciclo de recuperación:", error);
    } finally {
      this.recoveryCycleRunning = false;
    }
  }

  private emitScanFailed(
    scanId: number,
    tenantId: number,
    userId: number | null,
    reason: string,
  ): void {
    this.apiEvents.emit("radar_event", {
      event: "scan:failed",
      status: "failed",
      payload: { scanId, status: "failed", reason },
      tenantId,
      ...(userId === null ? {} : { userId }),
    });
  }

  private async processScanFinalization(job: ScanFinalizationJob): Promise<void> {
    let leaseRenewalInProgress = false;
    const leaseTimer = setInterval((): void => {
      if (leaseRenewalInProgress) return;
      leaseRenewalInProgress = true;
      void this.scanRepository
        .renewScanFinalizationLease(job.scanId)
        .catch((error: unknown): void => {
          console.error(
            `[SCAN RECOVERY] No se pudo renovar el lease del scan ${job.scanId}:`,
            error,
          );
        })
        .finally((): void => {
          leaseRenewalInProgress = false;
        });
    }, 30_000);
    leaseTimer.unref?.();

    try {
      const currentStatus = await this.scanRepository.getScanStatus(job.scanId);
      if (currentStatus === "running") {
        console.info(`[SCAN RECOVERY] Procesando finalización durable del scan ${job.scanId}.`);
        await this.enrichScanIPsInBulk(job.scanId);
        await this.finalizeScan(job.scanId);
      } else if (currentStatus !== "completed") {
        return;
      }

      const deltaAttempted = await this.scanRepository.hasScanDeltaBeenAttempted(job.scanId);
      if (!deltaAttempted) {
        try {
          await this.deltaService.computeDelta(job.scanId);
        } catch (deltaError) {
          console.error(
            `[DELTA] Fallo al calcular el delta del scan ${job.scanId}; el scan permanece completed:`,
            deltaError,
          );
        }
        await this.scanRepository.markScanDeltaAttempted(job.scanId);
      }

      const summary = await this.getScanSummary(job.scanId);
      if (!summary) {
        throw new Error(`Scan ${job.scanId} completed without a readable summary`);
      }

      const storedPayload = job.payload ?? {};
      const storedEventPayload = isRecord(storedPayload.payload) ? storedPayload.payload : {};
      this.apiEvents.emit("radar_event", {
        ...storedPayload,
        event: "scan:finished",
        status: "completed",
        analysisState: "complete",
        payload: {
          ...storedEventPayload,
          scanId: job.scanId,
          status: "completed",
        },
        summary,
        tenantId: job.tenantId,
        ...(job.userId === null ? {} : { userId: job.userId }),
      });

      await this.scanRepository.markTerminalEventEmitted(job.scanId);
      console.info(`[SCAN COMPLETED] Scan ${job.scanId} finalizado y notificado.`);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      console.error(
        `[SCAN RECOVERY] Falló el intento ${job.attempts} de finalizar scan ${job.scanId}:`,
        error,
      );
      const outcome = await this.scanRepository.markScanFinalizationAttemptFailed(
        job.scanId,
        this.readPositiveIntegerEnv("SCAN_FINALIZATION_MAX_ATTEMPTS", 3),
        reason,
      );
      if (outcome === "failed") {
        this.emitScanFailed(job.scanId, job.tenantId, job.userId, "finalization_failed");
      }
    } finally {
      clearInterval(leaseTimer);
    }
  }

  private async getScanSummary(scanId: number): Promise<ScanSummary | null> {
    const scanStatus = await this.scanRepository.getScanStatus(scanId);
    if (scanStatus !== "completed") return null;

    const targets = await this.scanRepository.getScanSummaryTargets(scanId);
    return buildScanSummary(targets);
  }

  async replayLatestScanState(tenantId: number, userId: number): Promise<void> {
    const latestScan = await this.scanRepository.getLatestStreamableScanForUser(tenantId, userId);
    if (!latestScan) return;

    if (latestScan.status === "running") {
      this.apiEvents.emit("radar_event", {
        event: "scan:started",
        status: "processing",
        payload: {
          scanId: latestScan.scanId,
          organizationId: latestScan.organizationId,
          targetRoot: latestScan.targetRoot,
          status: "running",
          createdAt:
            latestScan.createdAt instanceof Date
              ? latestScan.createdAt.toISOString()
              : String(latestScan.createdAt),
        },
        tenantId,
        userId,
      });
      return;
    }

    if (latestScan.status === "completed") {
      const summary = await this.getScanSummary(latestScan.scanId);
      this.apiEvents.emit("radar_event", {
        event: "scan:finished",
        status: "completed",
        analysisState: "complete",
        payload: {
          scanId: latestScan.scanId,
          organizationId: latestScan.organizationId,
          targetRoot: latestScan.targetRoot,
          status: "completed",
          createdAt:
            latestScan.createdAt instanceof Date
              ? latestScan.createdAt.toISOString()
              : String(latestScan.createdAt),
        },
        summary,
        tenantId,
        userId,
      });
      return;
    }

    this.emitScanFailed(
      latestScan.scanId,
      tenantId,
      userId,
      latestScan.failureReason ?? "scan_failed",
    );
  }

  async getCurrentActiveScan(
    tenantId: number,
    userId: number,
  ): Promise<{ scanId: number | bigint; created_at: string } | null> {
    const activeScan = await this.scanRepository.getCurrentActiveScanForUser(tenantId, userId);
    if (!activeScan) return null;

    const report = await this.getScanHostsForDelta(
      activeScan.id,
      activeScan.tenant_id,
      1,
      100,
      EMPTY_SCAN_HOST_FILTERS,
    );

    const createdAt =
      activeScan.created_at instanceof Date
        ? activeScan.created_at
        : new Date(String(activeScan.created_at));

    if (Number.isNaN(createdAt.getTime())) {
      throw new Error(`Invalid created_at value on active scan ${activeScan.id}`);
    }

    return {
      ...activeScan,
      created_at:
        activeScan.created_at instanceof Date
          ? activeScan.created_at.toISOString()
          : String(activeScan.created_at),
      ...report,
    };
  }
  async getAccessibleScanTenantId(
    scanId: number,
    actorTenantId: number,
    userId: number,
  ): Promise<number | null> {
    return this.scanRepository.getAccessibleScanTenantId(scanId, actorTenantId, userId);
  }

  async getMyLatestCompletedOrganizations(
    tenantId: number,
    userId: number,
  ): Promise<
    Array<{
      organizationId: number;
      organizationName: string | null;
      targetRoot: string;
      scanId: number;
      createdAt: Date;
    }>
  > {
    return this.scanRepository.getLatestCompletedOrganizationsForUser(tenantId, userId);
  }

  async saveWebhookTarget(
    scanId: number | bigint,
    target: AnalyzedTarget,
    analysis: { priority: number; appStatus: 0 | 1; isServerTrustful: boolean },
  ): Promise<number | false> {
    return this.scanRepository.saveUpdateByWebhook(
      scanId,
      target,
      analysis.priority,
      analysis.appStatus,
      analysis.isServerTrustful,
    );
  }

  async saveHttpAttempts(
    scanId: number | bigint,
    host: string,
    attempts: AnalyzedTarget["http_intel"]["attempts"],
  ): Promise<number> {
    return this.httpAttemptsService.saveForTarget(scanId, host, attempts);
  }

  async generateScanReport(
    scanId: number,
    tenantId: number,
    userId: number,
    _actorTenantType: string,
  ): Promise<
    | { kind: "ok"; pdf: Uint8Array; filename: string }
    | { kind: "not_found" }
    | { kind: "forbidden" }
  > {
    const scanTenantId: number | null = await this.scanRepository.getAccessibleScanTenantId(
      scanId,
      tenantId,
      userId,
    );
    if (scanTenantId === null) return { kind: "forbidden" };

    const report: ScanReportData | null = await this.scanRepository.getScanReportData(
      scanId,
      scanTenantId,
      userId,
      tenantId,
    );
    if (!report) return { kind: "not_found" };

    const pdf = await this.scanReportPdfService.generate(report);
    const safeRoot = report.scan.targetRoot
      .replace(/[^a-zA-Z0-9.-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return { kind: "ok", pdf, filename: `radar-report-${safeRoot || `scan-${scanId}`}.pdf` };
  }

  async getLatestScanDashboard(
    target: string | null,
    tenantId: number,
    userId: number,
    page: number,
    limit: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
    organizationId?: number,
  ): Promise<RadarReport | null> {
    const lastScan =
      organizationId === undefined
        ? await this.scanRepository.findLastScanByTarget(target, tenantId, userId)
        : await this.scanRepository.findLastScanByOrganizationId(organizationId, tenantId, userId);
    if (!lastScan) return null;

    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(
      lastScan.scanId,
      lastScan.scanTenantId,
      page,
      limit,
      filters,
    );
    const totalHosts = await this.scanRepository.countTargetsByScanId(
      lastScan.scanId,
      lastScan.scanTenantId,
      filters,
    );

    const previousAssetsCount = await this.scanRepository.countAssetsInPreviousScan(
      lastScan.targetRoot,
      lastScan.scanId,
      lastScan.scanTenantId,
      tenantId,
      userId,
      filters,
    );
    const filterOptions = await this.scanRepository.getScanFilterOptions(
      lastScan.scanId,
      lastScan.scanTenantId,
    );
    const summary = await this.getScanSummary(lastScan.scanId);

    const hosts = rawTargets.map(
      (row: {
        id: number;
        scanId: number;
        status: string;
        target: string;
        ip: string;
        asn: string | null;
        priority: number;
        webserver: string;
        statusCode?: number;
        hsts: boolean | null;
        csp: boolean | null;
        xfo: boolean | null;
        nosniff: boolean | null;
        analysisPhase: number;
        analysisState: string;
        analysisConfidence: string;
        evidenceJson: string | null;
        open_ports_raw: string;
        http_stack_raw: string;
        attempts_raw: string;
        vulnerabilitiesJson: string;
      }): Partial<FrontendAnalyzedTarget> => {
        const openPorts = parseJsonArray(row.open_ports_raw, isOpenPort);
        const httpStack = parseJsonArray(row.http_stack_raw, isTechnology);
        const attemptsData = parseJsonArray(row.attempts_raw, isBypassAttemptRow);
        const vulnerabilities = parseJsonArray(row.vulnerabilitiesJson, isVulnerabilityRecord);
        const evidence = parseEvidence(row.evidenceJson);
        const realStatusCode = row.statusCode ?? 0;

        return {
          id: row.id,
          scanId: row.scanId,
          status: row.status ? row.status.toLowerCase() : "idle",
          host: row.target,
          ip: row.ip,
          asn: row.asn,
          vulnerabilities: vulnerabilities,
          priority: row.priority,
          analysis_phase: row.analysisPhase === 3 ? 3 : 2,
          analysis_state: row.analysisState as AnalysisState,
          analysis_confidence: row.analysisConfidence as AnalysisConfidence,
          evidence: evidence,
          webserver: row.webserver || "Unkwnown",
          open_ports: openPorts,
          http_intel: {
            protocol: 1,
            status: realStatusCode,
            security: {
              hsts: row.hsts !== null ? Boolean(row.hsts) : null,
              csp: row.csp !== null ? Boolean(row.csp) : null,
              xfo: row.xfo !== null ? Boolean(row.xfo) : null,
              nosniff: row.nosniff !== null ? Boolean(row.nosniff) : null,
            },
            cookies: false, //  en el futuro  detección de cookies, se mapea aquí
            server: row.webserver || "Unkwnown",
            poweredBy: httpStack[0]?.name || null,
            // 🟢 Mapeo de intentos reales obtenidos de la base de datos
            attempts:
              attemptsData.length > 0
                ? attemptsData.map(
                    (a: BypassAttempRow): BypassAttempt => ({
                      method: a.method || "GET",
                      header: a.requestHeader || null,
                      status: a.statusCode ?? realStatusCode,
                      size: a.sizeBytes || 0,
                      timestamp: toValidDate(a.attemptedAt),
                    }),
                  )
                : [
                    {
                      method: "GET",
                      header: null,
                      status: realStatusCode,
                      size: 0,
                      timestamp: new Date(),
                    },
                  ],
            error: attemptsData[0]?.error || null,
            headers: {},
          },
        };
      },
    );

    return {
      scanId: lastScan.scanId,
      createdAt: lastScan.createdAt,
      previousAssetsCount,
      totalHosts,
      summary,
      filters: filterOptions,
      pagination: {
        page,
        limit,
        total: totalHosts,
        totalPages: Math.ceil(totalHosts / limit),
        hasNext: page < Math.ceil(totalHosts / limit),
        hasPrevious: page > 1,
      },
      hosts,
    };
  }

  async getExtendedIpInfo(ip: string): Promise<ASNIntel> {
    const api = `http://ip-api.com/json/${ip}?fields=status,message,regionName,org,as,asname,reverse,proxy,hosting,country,query}`;
    const response = await fetch(api, {
      method: "GET",
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      throw new Error(`[Error en la API]: ${response.statusText}`);
    }
    const data = (await response.json()) as ASNIntel;

    console.info("EXTENDED IP INFO:", data);
    return data;
  }

  async enrichScanIPsInBulk(scanId: number): Promise<void> {
    console.info(`[INFRASTRUCTURE] Iniciando enriquecimiento en lote para Scan ID: ${scanId}`);

    // 1. Buscar las IPs únicas que no tienen data asignada todavía
    const uniqueIps = await this.scanRepository.getUnenrichedUniqueIps(scanId);
    console.info(`[INFRASTRUCTURE] Se encontraron ${uniqueIps.length} IPs únicas a procesar.`);

    for (const ip of uniqueIps) {
      try {
        // 2. Llamada a la API externa
        const intelData = await this.getExtendedIpInfo(ip);

        if (intelData.status !== "success") {
          console.error(`[INFRASTRUCTURE] API falló para IP ${ip}: ${intelData.message}`);
          continue;
        }

        // 3. Propagación inmediata a todos los subdominios que usen esta IP en el scan
        await this.scanRepository.propagateIpIntelligence(scanId, ip, intelData);
        console.info(`[INFRASTRUCTURE] IP ${ip} procesada y propagada con éxito.`);

        // 4. Rate-limiting preventivo para el tier free de ip-api (1.5 segundos de respiro)
        await Bun.sleep(1400);
      } catch (error) {
        console.error(`[INFRASTRUCTURE] Error procesando la IP ${ip}:`, error);
      }
    }
    console.info(`[INFRASTRUCTURE] Enriquecimiento masivo finalizado para Scan ID: ${scanId}`);
  }

  async finalizeScan(scanId: number): Promise<ScanSummary> {
    const rows = await this.scanRepository.getTargetsForFinalization(scanId);

    const vulnerabilitiesMap = await cveServiceIterator(rows, this.scanRepository);

    const updates = rows.map((row): FinalizationTarget => {
      const wsVulns = row.webserver ? (vulnerabilitiesMap.get(row.webserver) ?? []) : [];
      const openPorts = JSON.parse(row.openPortsJson) as OpenPort[];
      const httpStack = JSON.parse(row.httpStackJson) as Technology[];
      const target = {
        scanId: row.scanId,
        id: row.id,
        host: row.host,
        ip: row.ip,
        url: row.host,
        status_code: row.statusCode,
        title: row.title,
        webserver: row.webserver,
        cdn: row.cdn,
        priority: row.priority,
        infra_type: row.infraType,
        action: 3,
        asn: null,
        asn_owner: null,
        country: null,
        http_intel: {
          protocol: 1,
          status: row.statusCode,
          security: {
            hsts: row.hsts !== null ? Boolean(row.hsts) : null,
            csp: row.csp !== null ? Boolean(row.csp) : null,
            xfo: row.xfo !== null ? Boolean(row.xfo) : null,
            nosniff: row.nosniff !== null ? Boolean(row.nosniff) : null,
          },
          server: row.webserver,
          poweredBy: null,
          cookies: null,
          attempts: [],
        },
        http_stack: httpStack,
        open_ports: openPorts,
        vulnerabilities: wsVulns,
        infra_status: null,
        app_status: row.appStatus,
        whois: {
          registrar: null,
          creationDate: null,
          expirationDate: null,
          nameServers: [],
          status: [],
          emails: null,
          raw: "",
        },
        whois_raw: null,
      } as unknown as AnalyzedTarget;

      const refined = row.infraCloud
        ? { ...target, infra_type: SENSORS.INFRA_TYPE.CLOUD }
        : refineInfraExposure(target);

      return {
        ...row,
        id: row.id,
        infraType: refined.infra_type,
        priority: calculatePriority(refined),
        analysisPhase: row.analysisPhase,
        analysisState: row.analysisState,
        vulnerabilities: wsVulns,
      };
    });

    await this.scanRepository.finalizeScan(scanId, updates);
    const summary = await this.getScanSummary(scanId);
    if (!summary) {
      throw new Error(`Scan ${scanId} was finalized without a completed summary`);
    }
    return summary;
  }

  async getHostDetailById(
    targetId: number,
    tenantId: number,
    userId: number,
  ): Promise<{
    target: {
      id: number;
      host: string;
      ip: string;
      title: string;
      statusCode: number;
      webserver: string;
      appStatus: number;
      priority: number;
      cdn: number;
      analysis_phase: AnalysisPhase;
      analysis_state: AnalysisState;
      analysis_confidence: AnalysisConfidence;
      evidence?: AnalysisEvidence;
      whois_raw: string | null;
      rootDomain: string;
      hsts: boolean | null;
      csp: boolean | null;
      xfo: boolean | null;
      nosniff: boolean | null;
    };
    ports: OpenPort[];
    httpStack: { name: string; version: string | null }[];
    infra: HostDetailInfans | null;
    whois: WhoisIntel | null;
    whois_raw: string | null;
    recentChanges: {
      changeType: number;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }[];
    sharedInfra: { host: string; relation: "same_ip"; dataSource: "ip_proximity" }[];
    proximityNotice: string;
  } | null> {
    const rawTarget = await this.scanRepository.getTargetBaseInfo(targetId, tenantId, userId);
    console.log(rawTarget);
    if (!rawTarget) return null;

    // Autogenerar rootDomain si la DB devolvió NULL
    const rootDomain = rawTarget.rootDomain || rawTarget.host.split(".").slice(-2).join(".");
    const {
      analysisPhase,
      analysisState,
      analysisConfidence,
      evidenceJson,
      whoisRaw,
      scanTenantId,
      ...targetBase
    } = rawTarget;

    const [ports, httpStack, infra, whois, recentChanges, sharedInfra] = await Promise.all([
      this.scanRepository.getPortsByTarget(targetId),
      this.scanRepository.getHttpStackByTarget(targetId),
      this.scanRepository.getInfraByIp(rawTarget.ip, scanTenantId),
      this.scanRepository.getWhoisByRootDomain(rootDomain, scanTenantId),
      this.scanRepository.getRecentChangesByHost(rawTarget.host, scanTenantId, tenantId, userId),
      this.scanRepository.getRelatedHostsByIp(
        rawTarget.ip,
        targetId,
        scanTenantId,
        tenantId,
        userId,
      ),
    ]);

    return {
      target: {
        ...targetBase,
        statusCode: Number(rawTarget.statusCode),
        rootDomain,
        cdn: Number(rawTarget.cdn),
        analysis_phase: analysisPhase === 3 ? 3 : 2,
        analysis_state: analysisState,
        analysis_confidence: analysisConfidence,
        ...(evidenceJson ? { evidence: parseEvidence(evidenceJson) } : {}),
        whois_raw: whoisRaw,
        hsts: rawTarget.hsts !== null ? Boolean(rawTarget.hsts) : null,
        csp: rawTarget.csp !== null ? Boolean(rawTarget.csp) : null,
        xfo: rawTarget.xfo !== null ? Boolean(rawTarget.xfo) : null,
        nosniff: rawTarget.nosniff !== null ? Boolean(rawTarget.nosniff) : null,
      },
      ports: ports || [],
      httpStack: httpStack || [],
      infra: infra ? { ...infra, scope: "ip" as const } : null,
      whois: whois || null,
      whois_raw: whoisRaw,
      recentChanges: recentChanges || [],
      sharedInfra: (sharedInfra || []).map(
        (item: {
          host: string;
        }): {
          host: string;
          relation: "same_ip";
          dataSource: "ip_proximity";
        } => ({
          ...item,
          relation: "same_ip" as const,
          dataSource: "ip_proximity" as const,
        }),
      ),
      proximityNotice:
        "Infrastructure and related hosts are associated by IP proximity; this does not imply they were scanned like the primary host.",
    };
  }

  async getScanHostsForDelta(
    scanId: number,
    tenantId: number,
    page: number,
    limit: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
    ip?: string,
  ): Promise<RadarReport> {
    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(
      scanId,
      tenantId,
      page,
      limit,
      filters,
      ip,
    );
    const totalHosts = await this.scanRepository.countTargetsByScanId(
      scanId,
      tenantId,
      filters,
      ip,
    );
    const filterOptions = await this.scanRepository.getScanFilterOptions(scanId, tenantId);
    const summary = await this.getScanSummary(scanId);

    // 1. Asignamos explícitamente el tipo de retorno en el map para evitar inferencia de undefined
    // Use Partial here because the DB rows don't contain the full FrontendAnalyzedTarget shape
    const hosts: Partial<FrontendAnalyzedTarget>[] = rawTargets
      .filter((row): row is NonNullable<typeof row> => Boolean(row))
      .map((row): Partial<FrontendAnalyzedTarget> => {
        const openPorts = Array.isArray(row.open_ports_raw)
          ? row.open_ports_raw.filter(isOpenPort)
          : parseJsonArray(row.open_ports_raw, isOpenPort);

        const httpStack = Array.isArray(row.http_stack_raw)
          ? row.http_stack_raw.filter(isTechnology)
          : parseJsonArray(row.http_stack_raw, isTechnology);

        const vulnerabilities = parseJsonArray(row.vulnerabilitiesJson, isVulnerabilityRecord);
        const attemptsData = parseJsonArray(row.attempts_raw, isBypassAttemptRow);
        const evidence = parseEvidence(row.evidenceJson);

        return {
          id: row.id,
          scanId: row.scanId,
          status: row.status ? row.status.toLowerCase() : "idle", // is the app alive or dead?
          host: row.target,
          ip: row.ip,
          asn: row.asn,
          vulnerabilities,
          url: row.url || row.target,
          priority: row.priority,
          analysis_phase: row.analysisPhase === 3 ? 3 : 2,
          analysis_state: row.analysisState,
          analysis_confidence: row.analysisConfidence,
          evidence,
          webserver: row.webserver || "Unkwnown",
          open_ports: openPorts,
          http_intel: {
            protocol: 1,
            status: row.statusCode,
            security: {
              hsts: row.hsts !== null ? Boolean(row.hsts) : null,
              csp: row.csp !== null ? Boolean(row.csp) : null,
              xfo: row.xfo !== null ? Boolean(row.xfo) : null,
              nosniff: row.nosniff ? Boolean(row.nosniff) : null,
            },
            server: row.webserver || "Unkwnown",
            poweredBy: httpStack[0]?.name ?? null,
            attempts:
              attemptsData.length > 0
                ? attemptsData.map(
                    (a): ScanHostAttempt => ({
                      method: a.method || "GET",
                      header: a.requestHeader || null,
                      status: a.statusCode || 0,
                      size: a.sizeBytes || 0,
                      timestamp: toValidDate(a.attemptedAt) || new Date().toISOString(),
                    }),
                  )
                : [],
            error: null,
            cookies: null,
            // cookies:
          },
          http_stack: httpStack,
        };
      });

    return {
      scanId,
      createdAt: new Date().toISOString(),
      totalHosts,
      summary,
      filters: filterOptions,
      pagination: {
        page,
        limit,
        total: totalHosts,
        totalPages: Math.ceil(totalHosts / limit),
        hasNext: page < Math.ceil(totalHosts / limit),
        hasPrevious: page > 1,
      },
      hosts,
    };
  }

  async getScanIpGroups(
    scanId: number,
    tenantId: number,
    page: number,
    limit: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
  ): Promise<{
    scanId: number;
    ips: Array<{ ip: string; subdomainCount: number; asn: string | null }>;
    pagination: {
      page: number;
      limit: number;
      total: number;
      totalPages: number;
      hasNext: boolean;
      hasPrevious: boolean;
    };
  }> {
    const [ips, total] = await Promise.all([
      this.scanRepository.findIpGroupsByScanId(scanId, tenantId, page, limit, filters),
      this.scanRepository.countIpGroupsByScanId(scanId, tenantId, filters),
    ]);
    const totalPages = Math.ceil(total / limit);

    return {
      scanId,
      ips,
      pagination: {
        page,
        limit,
        total,
        totalPages,
        hasNext: page < totalPages,
        hasPrevious: page > 1,
      },
    };
  }

  async getScanHostsByIp(
    scanId: number,
    ip: string,
    tenantId: number,
    page: number,
    limit: number,
    filters: ScanHostFilters = EMPTY_SCAN_HOST_FILTERS,
  ): Promise<RadarReport> {
    return this.getScanHostsForDelta(scanId, tenantId, page, limit, filters, ip);
  }

  async startScan(
    tenantId: number,
    target: string,
    isOsint: boolean,
    context: AuthContext,
    normalizedDomain: string,
    body: { target?: string; isOsintMode?: boolean },
    userId?: number,
  ): Promise<{ scanId: number; organizationId: number; status: "running"; createdAt: string }> {
    let targetOrgId: number;

    if (!body.target) {
      throw Errors.InvalidDomain();
    }
    if (isOsint) {
      const unverifiedOrg = await this.organizationService.findOrCreateUnverifiedOrg(
        normalizedDomain,
        context.tenantId,
        context.userId,
      );
      console.log("[IS OSINT MODE: GETTING UNVERIFIED ORG:]", { unverifiedOrg });
      if (!unverifiedOrg) {
        throw Errors.InvalidDomain();
      }
      targetOrgId = unverifiedOrg;
    } else {
      const org = await this.organizationService.findOrg(target);
      console.log("[IS ORGANIZATION VERIFIED:", { org });
      if (!org?.verified) {
        throw Errors.OrgNotVerified({ requiresVerification: true });
      }

      const userOrg = await this.organizationService.findUserOrganizationByDomain(
        normalizedDomain,
        context.userId,
        context.tenantId,
      );
      if (!userOrg) {
        throw Errors.UserNotInOrg({ requiresVerification: false });
      }

      if (userOrg.granted_role === "banned" || userOrg.granted_role === "viewer") {
        throw Errors.UnauthorizedRole();
      }

      targetOrgId = userOrg.organization_id;
    }

    const scanId = await this.scanRepository.createScanWithOptionalUser(
      tenantId,
      targetOrgId,
      normalizedDomain,
      userId ?? context.userId,
    );
    const createdAt = new Date().toISOString();
    const ownerUserId = userId ?? context.userId;
    const scanContext = {
      scanId,
      organizationId: targetOrgId,
      targetRoot: normalizedDomain,
      status: "running" as const,
      createdAt,
    };

    // Emitimos el contexto antes de despachar ECS para que el frontend pueda
    // asociar los primeros webhooks al scan correcto, incluso si llegan rápido.
    this.apiEvents.emit("radar_event", {
      event: "scan:started",
      status: "processing",
      payload: scanContext,
      tenantId,
      userId: ownerUserId,
    });

    try {
      // El worker cloud invocará handleWebhook mediante /api/webhook.
      await dispatchScanWorker({
        body,
        isOsint,
        context,
        targetOrgId,
        scanId,
      });
    } catch (error) {
      await this.scanRepository.markScanFailed(scanId);
      this.apiEvents.emit("radar_event", {
        event: "scan:failed",
        status: "failed",
        payload: { ...scanContext, status: "failed" },
        tenantId,
        userId: ownerUserId,
      });
      throw error;
    }

    return scanContext;
  }

  async getScanOwnerUserId(scanId: number): Promise<number | null> {
    return this.scanRepository.getScanOwnerUserId(scanId);
  }

  async belongsToTenantAndOrganization(
    scanId: number,
    tenantId: number,
    organizationId: number,
  ): Promise<boolean> {
    return this.scanRepository.belongsToTenantAndOrganization(scanId, tenantId, organizationId);
  }

  async handleWebhook({
    numericOrgId,
    numericScanId,
    numericTenantId,
    body,
    scanId,
  }: {
    numericOrgId: number;
    numericScanId: number;
    numericTenantId: number;
    body: RadarWebhookRequest;
    scanId: number | bigint;
  }): Promise<"completed" | "stale" | "processed"> {
    if (!scanId) {
      throw Errors.BadRequest();
    }
    if (isNaN(numericTenantId)) {
      console.log({ numericTenantId });
      throw Errors.UnauthorizedRole();
    }
    if (isNaN(numericOrgId) || isNaN(numericScanId)) {
      throw Errors.InvalidIdFormat();
    }

    const validScanContext = await this.belongsToTenantAndOrganization(
      numericScanId,
      numericTenantId,
      numericOrgId,
    );
    if (!validScanContext) {
      throw Errors.BadRequest("Bad Request: Scan context mismatch");
    }

    const eventKind = classifyScanWebhookEvent(body.event);

    if (eventKind === "completed") {
      const accepted = await this.scanRepository.requestScanFinalization(
        numericScanId,
        body as unknown as Record<string, unknown>,
      );
      if (!accepted) {
        console.warn(`[WEBHOOK] Terminal event ignored for non-running scan ${numericScanId}.`);
        return "stale";
      }

      console.info(
        `[WEBHOOK] Finalization request persisted for scan ${numericScanId}; recovery worker will process it.`,
      );
      void this.runScanRecoveryCycle();
      return "completed";
    }

    if (eventKind === "failed") {
      const rawReason = isRecord(body.payload) ? body.payload.reason : undefined;
      const reason: string =
        typeof rawReason === "string" ? rawReason.slice(0, 1000) : "worker_reported_failure";
      const marked = await this.scanRepository.markScanFailed(numericScanId, reason);
      if (!marked) return "stale";

      const ownerUserId = await this.getScanOwnerUserId(numericScanId).catch(() => null);
      this.emitScanFailed(numericScanId, numericTenantId, ownerUserId, reason);
      console.error(`[WORKER] Scan ${numericScanId} reportó fallo: ${reason}`);
      return "processed";
    }

    // Heartbeats and phase notifications update the durable liveness marker.
    // Only host events are interpreted as target payloads.
    const isActive = await this.scanRepository.recordScanActivity(numericScanId);
    if (!isActive) return "stale";

    if (eventKind === "heartbeat") {
      const ownerUserId = await this.getScanOwnerUserId(numericScanId);
      this.apiEvents.emit("radar_event", {
        event: "scan:heartbeat",
        status: "processing",
        payload: {
          scanId: numericScanId,
          status: "running",
          timestamp: body.timestamp ?? new Date().toISOString(),
        },
        tenantId: numericTenantId,
        ...(ownerUserId === null ? {} : { userId: ownerUserId }),
      });
      return "processed";
    }

    if (eventKind !== "host") {
      return "processed";
    }

    const {
      enrichedResponse,
      payload,
      priorityCalculated,
      statusCalculated,
      isTrustful,
      scoringTarget,
    } = sendToApiProccessedData(body);

    const ownerUserId = await this.getScanOwnerUserId(Number(payload.scanId));

    const savedResults = await this.saveWebhookTarget(payload.scanId, scoringTarget, {
      priority: priorityCalculated,
      appStatus: statusCalculated,
      isServerTrustful: !!isTrustful,
    });

    if (!savedResults) {
      return "stale";
    }

    if (scoringTarget.analysis_phase === 3 || scoringTarget.analysis_state === "complete") {
      await this.saveHttpAttempts(
        payload.scanId,
        scoringTarget.host,
        scoringTarget.http_intel?.attempts || [],
      );
    }

    this.apiEvents.emit("radar_event", {
      ...enrichedResponse,
      payload: {
        ...enrichedResponse.payload,
        http_intel: {
          ...enrichedResponse.payload.http_intel,
          attempts: scoringTarget.http_intel?.attempts || [],
        },
        vulnerabilities: scoringTarget.vulnerabilities ?? [],
        id: savedResults,
      },
      analysisState: scoringTarget.analysis_state ?? "partial",
      tenantId: numericTenantId,
      userId: ownerUserId,
    });
    console.log(
      `[STREAM-TRACE 1] Webhook recibido. ScanId: ${payload.scanId} | OwnerUserId: ${ownerUserId} | TenantId: ${numericTenantId}`,
    );
    return "processed";
  }
}
