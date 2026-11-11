import { PostgresScanRepository, type FinalizationTarget } from "./repository";
import { SENSORS } from "../const";
import { calculatePriority } from "./domain/heuristics/calculatePriority";
import { refineInfraExposure } from "./domain/heuristics/refineExposure";
import { HttpAttemptsService } from "./domain/services/httpAttemptsService";
import { ScanReportPdfService } from "./domain/services/scanReportPdfService";
import type {
  ASNIntel,
  AnalyzedTarget,
  FrontendAnalyzedTarget,
  OpenPort,
  RadarReport,
  Technology,
  AnalysisConfidence,
  AnalysisPhase,
  AnalysisState,
  AuthContext,
  RadarWebhookRequest,
  AnalysisEvidence,
  WhoisIntel,
  HostDetailInfans,
} from "../types";
import cloudWorker from "../../infra/scannerWorker";
import type { OrganizationService } from "../organizations/service";
import { Errors } from "../../helpers/errorHelper";
import type { EventEmitter } from "nodemailer/lib/xoauth2";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import type { DeltaEngineService } from "../delta/deltaService";
import { EMPTY_SCAN_HOST_FILTERS, type ScanHostFilters } from "./domain/scanFilters";
import cveService, { cveServiceIterator, type VulnerabilityRecord } from "../../helpers/cveService";

export class ScanService {
  constructor(
    private scanRepository: PostgresScanRepository,
    private httpAttemptsService: HttpAttemptsService,
    private scanReportPdfService: ScanReportPdfService,
    private organizationService: OrganizationService,
    private deltaService: DeltaEngineService,
    private apiEvents: EventEmitter,
  ) { }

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
      createdAt: string;
    }>
  > {
    return this.scanRepository.getLatestCompletedOrganizationsForUser(tenantId, userId);
  }

  async saveWebhookTarget(
    scanId: number | bigint,
    target: AnalyzedTarget,
    analysis: { priority: number; appStatus: number; isServerTrustful: boolean },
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
    const scanTenantId = await this.scanRepository.getAccessibleScanTenantId(
      scanId,
      tenantId,
      userId,
    );
    if (scanTenantId === null) return { kind: "forbidden" };

    const report = await this.scanRepository.getScanReportData(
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
  ): Promise<RadarReport | null> {
    const lastScan = await this.scanRepository.findLastScanByTarget(target, tenantId, userId);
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
        const openPorts = row.open_ports_raw ? JSON.parse(row.open_ports_raw) : [];
        const httpStack = row.http_stack_raw ? JSON.parse(row.http_stack_raw) : [];
        const attemptsData = row.attempts_raw ? JSON.parse(row.attempts_raw) : [];
        const vulnerabilities = row.vulnerabilitiesJson ? JSON.parse(row.vulnerabilitiesJson) : [];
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
          analysis_phase: (row.analysisPhase === 3 ? 3 : 2) as AnalysisPhase,
          analysis_state: row.analysisState as AnalysisState,
          analysis_confidence: row.analysisConfidence as AnalysisConfidence,
          evidence: row.evidenceJson ? JSON.parse(row.evidenceJson) : undefined,
          webserver: row.webserver || "Desconocido",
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
            server: row.webserver || "Desconocido",
            poweredBy: httpStack[0]?.name || null,
            // 🟢 Mapeo de intentos reales obtenidos de la base de datos
            attempts:
              attemptsData.length > 0
                ? attemptsData.map(
                  (a: {
                    method: string;
                    requestHeader: string;
                    statusCode: number;
                    sizeBytes: number;
                    attemptedAt: Date;
                  }): {
                    method: string;
                    header: string | null;
                    status: number;
                    size: number;
                    timestamp: Date;
                  } => ({
                    method: a.method || "GET",
                    header: a.requestHeader || null,
                    status: a.statusCode ?? realStatusCode,
                    size: a.sizeBytes || 0,
                    timestamp: a.attemptedAt || new Date().toISOString(),
                  }),
                )
                : [
                  {
                    method: "GET",
                    header: null,
                    status: realStatusCode,
                    size: 0,
                    timestamp: new Date().toISOString(),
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

  // executeDockerScan(
  //   target: string,
  //   tenantId: number,
  //   organizationId: number,
  //   network: string,
  //   scanId: number,
  //   isOsintMode: boolean,
  // ): string {
  //   const cleanTarget = target.trim().toLowerCase();
  //   const webhookUrl = `http://radar-api:8080/api/webhook?tenant_id=${tenantId}&org_id=${organizationId}`;

  //   const dockerArgs = [
  //     "run",
  //     "--rm",
  //     "--network",
  //     network,
  //     "-e",
  //     `WEBHOOK_URL=${webhookUrl}`,
  //     "-e",
  //     `NODE_ENV=dev`,
  //     "-e",
  //     `SCAN_ID=${scanId}`,
  //     "-e",
  //     "IS_DOCKER=false",
  //     "-e",
  //     `IS_OSINT=${isOsintMode}`,
  //     "--entrypoint",
  //     "bun",
  //     "chmod351/radar:latest",
  //     "run",
  //     "src/app/use-cases/index.ts",
  //     cleanTarget,
  //   ];

  //   const child = spawn("docker", dockerArgs, { stdio: "inherit" });

  //   child.on("error", (err): void => console.error(`[SISTEMA OPERATIVO ERROR]:`, err.message));

  //   return `docker ${dockerArgs.join(" ")}`;
  // }

  async getExtendedIpInfo(ip: string): Promise<ASNIntel> {
    const api = `http://ip-api.com/json/${ip}?fields=status,message,regionName,org,as,asname,reverse,proxy,hosting,country,query}`;
    const response = await fetch(api, {
      method: "GET",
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

  async finalizeScan(scanId: number): Promise<void> {
    const rows = await this.scanRepository.getTargetsForFinalization(scanId);

    const vulnerabilitiesMap = await cveServiceIterator(rows);
    const updates = rows.map((row): FinalizationTarget => {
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
        vulnerabilities: vulnerabilitiesMap.has(row.host) ? vulnerabilitiesMap.get(row.host) : [],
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
        vulnerabilities: vulnerabilitiesMap.has(row.host) ? vulnerabilitiesMap.get(row.host) : [],
      } as FinalizationTarget;
    });

    await this.scanRepository.finalizeScan(scanId, updates);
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
        analysis_state: analysisState as AnalysisState,
        analysis_confidence: analysisConfidence as AnalysisConfidence,
        ...(evidenceJson ? { evidence: JSON.parse(evidenceJson) } : {}),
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


    // 1. Asignamos explícitamente el tipo de retorno en el map para evitar inferencia de undefined
    // Use Partial here because the DB rows don't contain the full FrontendAnalyzedTarget shape
    const hosts: Partial<FrontendAnalyzedTarget>[] = rawTargets
      .filter((row): row is NonNullable<typeof row> => Boolean(row))
      .map((row): Partial<FrontendAnalyzedTarget> => {
        const openPorts: OpenPort[] = row.open_ports_raw
          ? typeof row.open_ports_raw === "string"
            ? JSON.parse(row.open_ports_raw)
            : row.open_ports_raw
          : [];

        // Parseo seguro de http_stack
        const httpStack = row.http_stack_raw
          ? typeof row.http_stack_raw === "string"
            ? JSON.parse(row.http_stack_raw)
            : row.http_stack_raw
          : [];
        const vulnerabilities = row.vulnerabilitiesJson ? JSON.parse(row.vulnerabilitiesJson) : [];
        const attemptsData = row.attempts_raw ? JSON.parse(row.attempts_raw) : [];

        return {
          id: row.id as number,
          scanId: row.scanId as number,
          status: (row.status as string) ? (row.status.toLowerCase() as string) : "idle", // is the app alive or dead?
          host: row.target as string,
          ip: row.ip as string,
          asn: row.asn,
          vulnerabilities,
          url: (row.url as string) || (row.target as string),
          priority: row.priority as number,
          analysis_phase: (row.analysisPhase === 3 ? 3 : 2) as AnalysisPhase,
          analysis_state: row.analysisState as AnalysisState,
          analysis_confidence: row.analysisConfidence as AnalysisConfidence,
          evidence: row.evidenceJson ? JSON.parse(row.evidenceJson) : undefined,
          webserver: (row.webserver as string) || "Desconocido",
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
            server: (row.webserver as string) || "Desconocido",
            poweredBy: (httpStack[0]?.name as string) || null,
            attempts:
              attemptsData.length > 0
                ? attemptsData.map(
                  (a: {
                    sizeBytes: number;
                    attemptedAt: Date;
                    statusCode: number;
                    requestHeader: string;
                    method: string;
                  }) => ({
                    method: a.method || "GET",
                    header: a.requestHeader || null,
                    status: a.statusCode,
                    size: a.sizeBytes || 0,
                    timestamp: a.attemptedAt || new Date().toISOString(),
                  }),
                )
                : [],
            error: null,
            cookies: null,
            // cookies:
          },
          http_stack: httpStack as Technology[],
        };
      });

    return {
      scanId,
      createdAt: new Date().toISOString(),
      totalHosts,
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
  ): Promise<number> {
    let targetOrgId: number;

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
      userId,
    );
    // el worker cloud va a invocar al handleWebhook atravez de el endpoint /api/webhook
    await cloudWorker({
      body,
      isOsint,
      context,
      targetOrgId,
      scanId,
    });
    return scanId;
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
    console.log("conexto validado", validScanContext);

    if (body.status === "completed" || body.event?.includes("finished")) {
      console.log("webhook completo o finalizado");
      if (scanId) {
        this.enrichScanIPsInBulk(Number(scanId))
          .then(async (): Promise<void> => {
            await this.finalizeScan(Number(scanId));
            await this.deltaService.computeDelta(Number(scanId));
            const ownerUserId = await this.getScanOwnerUserId(Number(scanId));
            console.log("[SCAN COMPLETED]");
            this.apiEvents.emit("radar_event", {
              ...body,
              status: "completed",
              analysisState: "complete",
              tenantId: numericTenantId,
              userId: ownerUserId,
            });
          })
          .catch((err): void =>
            console.error(`[CRITICAL] Fallo en background del Webhook (ScanId: ${scanId}):`, err),
          );
      }
      return "completed";
    }

    // CASO 2: Evento en progreso (streaming)
    const {
      enrichedResponse,
      payload,
      priorityCalculated,
      statusCalculated,
      isTrustful,
      scoringTarget,
    } = sendToApiProccessedData(body);

    console.log("Enviado a processar la data");

    const ownerUserId = await this.getScanOwnerUserId(Number(payload.scanId));
    console.log("[WEBHOOK: OwnerUserId]", ownerUserId);

    let foundVulnerabilities: VulnerabilityRecord[] = [];
    if (scoringTarget.webserver) {
      foundVulnerabilities = await cveService(scoringTarget.webserver);
    }

    scoringTarget.vulnerabilities = foundVulnerabilities;
    const savedResults = await this.saveWebhookTarget(payload.scanId, scoringTarget, {
      priority: priorityCalculated,
      appStatus: statusCalculated,
      isServerTrustful: !!isTrustful,
    });
    //  El estado stale (obsoleto / descartado por antigüedad o versión)
    //  significa que el webhook que llegó con este resultado pertenece a una fase o escaneo más viejo
    //  que el que la base de datos ya tiene registrado para ese mismo host.

    if (!savedResults) {
      return "stale";
    }

    if (scoringTarget.analysis_phase === 3 || scoringTarget.analysis_state === "complete") {
      const savedAttempt = await this.saveHttpAttempts(
        payload.scanId,
        scoringTarget.host,
        scoringTarget.http_intel?.attempts || [],
      );
    }

    this.apiEvents.emit("radar_event", {
      ...enrichedResponse,
      payload: {
        ...enrichedResponse.payload,
        vulnerabilities: foundVulnerabilities,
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
