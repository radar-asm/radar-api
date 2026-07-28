import { spawn } from "node:child_process";
import { type SQLiteScanRepository } from "./repository";
import type { ASNIntel, RadarReport } from "../types";

export class ScanService {
  constructor(private scanRepository: SQLiteScanRepository) {}

  async saveWebhookTarget(
    scanId: number | bigint,
    target: any,
    analysis: { priority: number; appStatus: number; isServerTrustful: boolean },
  ) {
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

    const hosts = rawTargets.map((row) => {
      return {
        id: row.id | row.target_id,
        scanId: row.scanId,
        status: row.status ? row.status.toLowerCase() : "idle",
        target: row.target,
        ip: row.ip,
        priority: row.priority,
        webserver: row.webserver || "Desconocido",
        open_ports: JSON.parse(row.open_ports_raw),
        http_intel: [
          {
            protocol: 1,
            status: 200,
            security: {
              hsts: Boolean(row.hsts),
              csp: Boolean(row.csp),
              xfo: Boolean(row.xfo),
              nosniff: Boolean(row.nosniff),
              "strict-transport-security": Boolean(row.hsts),
              "content-security-policy": Boolean(row.csp),
              "x-frame-options": Boolean(row.xfo),
              "x-content-type-options": Boolean(row.nosniff),
            },
            server: row.webserver || "Unknown",
            poweredBy: JSON.parse(row.http_stack_raw)[0]?.name || null,
            attempts: [],
            error: null,
          },
        ],
      };
    });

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
      // "-v",
      // "radar-api_radar_data:/app/data",
      "--entrypoint",
      "bun",
      "chmod351/radar:latest",
      "run",
      "src/app/use-cases/index.ts",
      cleanTarget,
    ];

    const child = spawn("docker", dockerArgs, { stdio: "inherit" });

    child.on("error", (err) => console.error(`[SISTEMA OPERATIVO ERROR]:`, err.message));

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

  async getHostDetailById(targetId: number, tenantId: number) {
    const target = await this.scanRepository.getTargetBaseInfo(targetId, tenantId);

    if (!target) return null;
    const [ports, httpStack, infra, whois, recentChanges, sharedInfra] = await Promise.all([
      this.scanRepository.getPortsByTarget(targetId),
      this.scanRepository.getHttpStackByTarget(targetId),
      this.scanRepository.getInfraByIp(target.ip, tenantId),
      this.scanRepository.getWhoisByRootDomain(target.rootDomain, tenantId),
      this.scanRepository.getRecentChangesByHost(target.host, tenantId),
      this.scanRepository.getRelatedHostsByIp(target.ip, targetId, tenantId),
    ]);

    return {
      target,
      ports,
      httpStack,
      infra,
      whois,
      recentChanges,
      sharedInfra,
    };
  }
  async getScanHostsForDelta(scanId: number, tenantId: number): Promise<RadarReport> {
    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(scanId, tenantId);

    const hosts = rawTargets.map((row) => {
      const open_ports = row.open_ports_raw
        ? typeof row.open_ports_raw === "string"
          ? JSON.parse(row.open_ports_raw)
          : row.open_ports_raw
        : [];

      const httpStack = row.http_stack_raw
        ? typeof row.http_stack_raw === "string"
          ? JSON.parse(row.http_stack_raw)
          : row.http_stack_raw
        : [];

      return {
        id: row.id || row.target_id,
        scanId: row.scanId,
        status: row.status ? row.status.toLowerCase() : "idle",
        target: row.target,
        ip: row.ip,
        priority: row.priority,
        webserver: row.webserver || "Desconocido",
        open_ports: JSON.parse(row.open_ports_raw) || open_ports,
        http_intel: [
          {
            protocol: 1,
            status: 200,
            security: {
              hsts: Boolean(row.hsts),
              csp: Boolean(row.csp),
              xfo: Boolean(row.xfo),
              nosniff: Boolean(row.nosniff),
              "strict-transport-security": Boolean(row.hsts),
              "content-security-policy": Boolean(row.csp),
              "x-frame-options": Boolean(row.xfo),
              "x-content-type-options": Boolean(row.nosniff),
            },
            server: row.webserver || "Unknown",
            poweredBy: httpStack[0]?.name || null,
            attempts: [],
            error: null,
          },
        ],
      };
    });

    return {
      scanId,
      createdAt: "",
      totalHosts: hosts.length,
      hosts,
    };
  }
  async startScan(tenantId: number, orgId: number, target: string): Promise<number> {
    const scanId = await this.scanRepository.createScan(tenantId, orgId, target);
    return scanId;
  }
}
