import { spawn } from "node:child_process";
import type { SQLiteScanRepository } from "./repository";
import type { ASNIntel, RadarReport } from "../types";
import { validateDeltaPayload, type CustomDeltaRequest } from "./deltaContract";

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

  async getLatestScanDashboard(target: string): Promise<RadarReport | null> {
    const lastScan = await this.scanRepository.findLastScanByTarget(target);
    if (!lastScan) return null;

    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(lastScan.scanId);
    const previousAssetsCount = await this.scanRepository.countAssetsInPreviousScan(
      target,
      lastScan.scanId,
    );

    const hosts = rawTargets.map((row) => {
      return {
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
      hosts,
    };
  }

  executeDockerScan(target: string, network: string): string {
    const cleanTarget = target.trim().toLowerCase();
    const webhookUrl = "http://radar-api:8080/api/webhook";

    const dockerArgs = [
      "run",
      "--rm",
      "--network",
      network,
      "-e",
      `WEBHOOK_URL=${webhookUrl}`,
      "-e",
      "IS_DOCKER=true",
      "-v",
      "radar-api_radar_data:/app/data",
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
    const api = `http://ip-api.com/json/${ip}?fields=status,message,regionName,org,as,asname,reverse,proxy,hosting,query}`;
    const response = await fetch(api, {
      method: "GET",
    });
    if (!response.ok) {
      throw new Error(`[Error en la API]: ${response.statusText}`);
    }
    const data = (await response.json()) as ASNIntel;

    return data;
  }

  async enrichScanIPsInBulk(scanId: number): Promise<void> {
    console.log(`[INFRASTRUCTURE] Iniciando enriquecimiento en lote para Scan ID: ${scanId}`);

    // 1. Buscar las IPs únicas que no tienen data asignada todavía
    const uniqueIps = await this.scanRepository.getUnenrichedUniqueIps(scanId);
    console.log(`[INFRASTRUCTURE] Se encontraron ${uniqueIps.length} IPs únicas a procesar.`);

    for (const ip of uniqueIps) {
      try {
        // 2. Llamada a la API externa
        const intelData = await this.getExtendedIpInfo(ip);

        if (intelData.status === "fail") {
          console.warn(`[INFRASTRUCTURE] API falló para IP ${ip}: ${intelData.message}`);
          continue;
        }

        // 3. Propagación inmediata a todos los subdominios que usen esta IP en el scan
        await this.scanRepository.propagateIpIntelligence(ip, intelData);
        console.log(`[INFRASTRUCTURE] IP ${ip} procesada y propagada con éxito.`);

        // 4. Rate-limiting preventivo para el tier free de ip-api (1.5 segundos de respiro)
        await Bun.sleep(1400);
      } catch (error) {
        console.error(`[INFRASTRUCTURE] Error procesando la IP ${ip}:`, error);
      }
    }

    console.log(`[INFRASTRUCTURE] Enriquecimiento masivo finalizado para Scan ID: ${scanId}`);
  }
  async getHistoricalDelta(payload: any) {
    // 1. Validar Contrato Estricto
    const error = validateDeltaPayload(payload);
    if (error) throw new Error(`CONTRATO_VIOLADO: ${error}`);

    const dto = payload as CustomDeltaRequest;
    return await this.scanRepository.getCustomDeltaRelational(dto);
  }
}
