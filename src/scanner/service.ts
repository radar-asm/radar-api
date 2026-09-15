import { spawn } from "node:child_process";
import { type SQLiteScanRepository } from "./repository";
import type {
  ASNIntel,
  AnalyzedTarget,
  FrontendAnalyzedTarget,
  OpenPort,
  RadarReport,
  Technology,
} from "../types";

export class ScanService {
  constructor(private scanRepository: SQLiteScanRepository) {}

  async saveWebhookTarget(
    scanId: number | bigint,
    target: AnalyzedTarget,
    analysis: { priority: number; appStatus: number; isServerTrustful: boolean },
  ): Promise<void> {
    return this.scanRepository.saveUpdateByWebhook(
      scanId,
      target,
      analysis.priority,
      analysis.appStatus,
      analysis.isServerTrustful,
    );
  }

  async getLatestScanDashboard(
    target: string | null,
    tenantId: number,
  ): Promise<RadarReport | null> {
    const lastScan = await this.scanRepository.findLastScanByTarget(target, tenantId);
    if (!lastScan) return null;

    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(
      lastScan.scanId,
      tenantId,
    );
    const previousAssetsCount = await this.scanRepository.countAssetsInPreviousScan(
      lastScan.targetRoot,
      lastScan.scanId,
      tenantId,
    );
    console.log({ rawTargets });
    const hosts = rawTargets.map(
      (row: {
        id: number;
        scanId: number;
        status: string;
        target: string;
        ip: string;
        priority: number;
        webserver: string;
        statusCode?: number; // 👈 Agregar el campo desde la DB
        hsts: boolean;
        csp: boolean;
        xfo: boolean;
        nosniff: boolean;
        open_ports_raw: string;
        http_stack_raw: string;
      }) => {
        // Manejo de JSON.parse seguro por si vienen vacíos
        const openPorts = row.open_ports_raw ? JSON.parse(row.open_ports_raw) : [];
        const httpStack = row.http_stack_raw ? JSON.parse(row.http_stack_raw) : [];
        const realStatusCode = row.statusCode ?? 0;
        console.log(realStatusCode, row.statusCode, row.status);

        return {
          id: row.id,
          scanId: row.scanId,
          status: row.status ? row.status.toLowerCase() : "idle",
          host: row.target,
          ip: row.ip,
          priority: row.priority,
          webserver: row.webserver || "Desconocido",
          open_ports: openPorts,
          http_intel: {
            protocol: 1,
            status: realStatusCode,
            security: {
              hsts: Boolean(row.hsts),
              csp: Boolean(row.csp),
              xfo: Boolean(row.xfo),
              nosniff: Boolean(row.nosniff),
            },
            cookies: false,
            server: row.webserver || "Desconocido",
            poweredBy: httpStack[0]?.name || null,
            attempts: [
              {
                method: "GET",
                header: null,
                status: realStatusCode,
                size: 0,
                timestamp: new Date().toISOString(),
              },
            ],
            error: null,
          },
        };
      },
    );
    return {
      scanId: lastScan.scanId,
      createdAt: lastScan.createdAt,
      previousAssetsCount,
      totalHosts: hosts.length,
      hosts,
    };
  }

  executeDockerScan(
    target: string,
    tenantId: number,
    organizationId: number,
    network: string,
    scanId: number,
    isOsintMode: boolean,
  ): string {
    const cleanTarget = target.trim().toLowerCase();
    const webhookUrl = `http://radar-api:8080/api/webhook?tenant_id=${tenantId}&org_id=${organizationId}`;

    const dockerArgs = [
      "run",
      "--rm",
      "--network",
      network,
      "-e",
      `WEBHOOK_URL=${webhookUrl}`,
      "-e",
      `NODE_ENV=dev`,
      "-e",
      `SCAN_ID=${scanId}`,
      "-e",
      "IS_DOCKER=false",
      "-e",
      `IS_OSINT=${isOsintMode}`,
      "--entrypoint",
      "bun",
      "chmod351/radar:latest",
      "run",
      "src/app/use-cases/index.ts",
      cleanTarget,
    ];

    const child = spawn("docker", dockerArgs, { stdio: "inherit" });

    child.on("error", (err): void => console.error(`[SISTEMA OPERATIVO ERROR]:`, err.message));

    return `docker ${dockerArgs.join(" ")}`;
  }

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

  async getHostDetailById(
    targetId: number,
    tenantId: number,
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
      cdn: boolean;
      rootDomain: string;
      hsts: boolean;
      csp: boolean;
      xfo: boolean;
      nosniff: boolean;
    };
    ports: OpenPort[];
    httpStack: {
      port: number;
      service: string;
      version: string | null;
      protocol: number;
      transport: number;
    }[];
    infra: {
      asn: string;
      asnOwner: string;
      org: string;
      country: string;
      asname: string;
      region: string;
      isCloud: boolean;
      isProxy: boolean;
      reverse: string;
      lastUpdated: string;
    } | null;
    whois: {
      registrar: string;
      creationDate: string;
      expirationDate: string;
      nameServers: string[];
      emails: string[];
    } | null;
    recentChanges: {
      changeType: number;
      fieldChanged: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }[];
    sharedInfra: { host: string }[];
  } | null> {
    const rawTarget = await this.scanRepository.getTargetBaseInfo(targetId, tenantId);
    console.log(rawTarget);
    if (!rawTarget) return null;

    // Autogenerar rootDomain si la DB devolvió NULL
    const rootDomain = rawTarget.rootDomain || rawTarget.host.split(".").slice(-2).join(".");

    const [ports, httpStack, infra, whois, recentChanges, sharedInfra] = await Promise.all([
      this.scanRepository.getPortsByTarget(targetId),
      this.scanRepository.getHttpStackByTarget(targetId),
      this.scanRepository.getInfraByIp(rawTarget.ip, tenantId),
      this.scanRepository.getWhoisByRootDomain(rootDomain, tenantId),
      this.scanRepository.getRecentChangesByHost(rawTarget.host, tenantId),
      this.scanRepository.getRelatedHostsByIp(rawTarget.ip, targetId, tenantId),
    ]);

    return {
      target: {
        ...rawTarget,
        statusCode: Number(rawTarget.statusCode),
        rootDomain,
        cdn: Boolean(rawTarget.cdn),
        hsts: Boolean(rawTarget.hsts),
        csp: Boolean(rawTarget.csp),
        xfo: Boolean(rawTarget.xfo),
        nosniff: Boolean(rawTarget.nosniff),
      },
      ports: ports || [],
      httpStack: httpStack || [],
      infra: infra || null,
      whois: whois || null,
      recentChanges: recentChanges || [],
      sharedInfra: sharedInfra || [],
    };
  }

  async getScanHostsForDelta(scanId: number, tenantId: number): Promise<RadarReport> {
    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(scanId, tenantId);

    // 1. Asignamos explícitamente el tipo de retorno en el map para evitar inferencia de undefined
    // Use Partial here because the DB rows don't contain the full FrontendAnalyzedTarget shape
    const hosts: Partial<FrontendAnalyzedTarget>[] = rawTargets
      .filter((row): row is NonNullable<typeof row> => Boolean(row)) // Limpia elementos null/undefined si los hubiera
      .map((row): Partial<FrontendAnalyzedTarget> => {
        // Parseo seguro de open_ports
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

        return {
          id: row.id as number,
          scanId: row.scanId as number,
          status: (row.status as string) ? (row.status.toLowerCase() as string) : "idle",
          host: row.target as string,
          ip: row.ip as string,
          url: (row.url as string) || (row.target as string),
          priority: row.priority as number,
          webserver: (row.webserver as string) || "Desconocido",
          open_ports: openPorts, // Usa la constante ya parseada arriba
          // Estructura de HttpIntel
          http_intel: {
            protocol: 1,
            status: 200,
            security: {
              hsts: Boolean(row.hsts),
              csp: Boolean(row.csp),
              xfo: Boolean(row.xfo),
              nosniff: Boolean(row.nosniff),
            },
            server: (row.webserver as string) || "Unknown",
            poweredBy: (httpStack[0]?.name as string) || null,
            attempts: [],
            error: null,
            cookies: false,
            // cookies: Boolean(row.cookies),
          },
          http_stack: httpStack as Technology[],
        };
      });

    return {
      scanId,
      createdAt: new Date().toISOString(),
      totalHosts: hosts.length,
      hosts,
    };
  }
  async startScan(
    tenantId: number,
    orgId: number,
    target: string,
    userId?: number,
  ): Promise<number> {
    const scanId = await this.scanRepository.createScanWithOptionalUser(
      tenantId,
      orgId,
      target,
      userId,
    );
    return scanId;
  }

  async getScanOwnerUserId(scanId: number): Promise<number | null> {
    return this.scanRepository.getScanOwnerUserId(scanId);
  }
}
