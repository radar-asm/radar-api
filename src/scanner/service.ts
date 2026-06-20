import { spawn } from "node:child_process";
import type { SQLiteScanRepository } from "./repository";
import type { ASNIntel, RadarReport } from "../types";
import type { DeltaFilters } from "./deltaContract";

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

  async getLatestScanDashboard(target: string, tenantId: number): Promise<RadarReport | null> {
    const lastScan = await this.scanRepository.findLastScanByTarget(target, tenantId);
    if (!lastScan) return null;

    const rawTargets = await this.scanRepository.findTargetsMetadataByScanId(
      lastScan.scanId,
      tenantId,
    );
    const previousAssetsCount = await this.scanRepository.countAssetsInPreviousScan(
      target,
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
      this.scanRepository.getWhoisByRootDomain(target.rootDomain,tenantId),
      this.scanRepository.getRecentChangesByHost(target.host,tenantId),
      this.scanRepository.getRelatedHostsByIp(target.ip, targetId,tenantId),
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
  async associateScanToCorporate(scanId: number, tenantId: number, orgId: number) {
    try {
      const res = await this.scanRepository.associateScanToCorporate(scanId, tenantId, orgId);
      return res;
    } catch (e) {
      /* handle error */
      console.error(e);
      throw new Error(e);
    }
  }
}

export class DeltaEngineService {
  constructor(private scanRepository: SQLiteScanRepository) {}
  // disparado por el webhook para trackear cambios
  async computeDelta(currentScanId: number): Promise<void> {
    const scanInfo = this.scanRepository["db"]
      .query(`SELECT target_root FROM scans WHERE id = ?`)
      .get(currentScanId) as { target_root: string } | null;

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
        `SELECT id FROM scans WHERE target_root = $target AND id < $currentId ORDER BY created_at DESC LIMIT 1`,
      )
      .get({ $target: targetRoot, $currentId: currentScanId }) as { id: number } | null;

    // Si no hay escaneo anterior, todo el universo actual es ADDED (1)
    if (!prevScan) {
      console.warn(
        `[DELTA ENGINE] Primer escaneo histórico para ${targetRoot}. Indexando estado inicial.`,
      );
      const currentTargets = this.scanRepository["db"]
        .query("SELECT host FROM targets WHERE scan_id = ?")
        .all(currentScanId) as { host: string }[];

      const tx = this.scanRepository["db"].transaction(() => {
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

    const currentMap = new Map<string, any>();
    const prevMap = new Map<string, any>();

    // Forzamos la lectura explícita de campos para evitar descalces por SELECT *
    const targetFields = ["host", "ip", "status_code", "webserver", "app_status", "title"];
    const queryStr = `SELECT ${targetFields.join(", ")} FROM targets WHERE scan_id = ?`;

    (this.scanRepository["db"].query(queryStr).all(currentScanId) as any[]).forEach((t) =>
      currentMap.set(t.host, t),
    );

    (this.scanRepository["db"].query(queryStr).all(prevScanId) as any[]).forEach((t) =>
      prevMap.set(t.host, t),
    );

    const criticalFields = ["ip", "status_code", "webserver", "app_status", "title"];

    const tx = this.scanRepository["db"].transaction(() => {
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
    previousId: number | undefined,
    filters?: DeltaFilters,
  ) {
    let query = `
    SELECT host, change_type as changeType, field_changed as field, old_value as oldValue, new_value as newValue, created_at as createdAt
    FROM scan_changes
    WHERE scan_id = ?
  `;
    const params: any[] = [currentId];

    if (filters) {
      if (filters.app_status && filters.app_status.length > 0) {
        query += ` AND (field_changed = 'app_status' AND new_value IN (${filters.app_status.map(() => "?").join(",")}))`;
        params.push(...filters.app_status.map(String));
      }

      if (filters.webservers && filters.webservers.length > 0) {
        query += ` AND (field_changed = 'webserver' AND new_value IN (${filters.webservers.map(() => "?").join(",")}))`;
        params.push(...filters.webservers);
      }
    }

    query += " ORDER BY id ASC";

    return this.scanRepository["db"].prepare(query).all(...params);
  }
  async getLastsChanges(scanId: number) {
    const res = await this.scanRepository.getRecentScansHistory(scanId);
    return res;
  }
}
