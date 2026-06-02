import { EventEmitter } from "node:events";
import type { ScanService } from "./service";
import { calculatePriority } from "./services/calculatePriority";
import type {
  AnalyzedTarget,
  EventSubdomainAnalisys,
  OpenPort,
  RadarWebhookRequest,
  Technology,
} from "../types";
import { calculateStatus, getServerInfo } from "./services/calculateStatus";
import { isServerInfoTrustful } from "./services/isServerInfoTrustful";
import { validateDeltaPayload, type CustomDeltaRequest } from "./deltaContract";

export class ScanController {
  constructor(
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Set<ReadableStreamDefaultController>,
  ) {}

  // POST /api/scan
  startScan = async (req: Request): Promise<Response> => {
    const body = (await req.json()) as { target?: string };
    if (!body.target) return new Response("no target", { status: 400 });

    const dockerNetwork = process.env.RADAR_NETWORK || "bridge";
    const cmd = this.scanService.executeDockerScan(body.target, dockerNetwork);

    return Response.json({ status: "processing", target: body.target, comandoGenerado: cmd });
  };

  // GET /api/scan/last
  getLastScan = async (req: Request): Promise<Response> => {
    const urlObj = new URL(req.url);
    const target = urlObj.searchParams.get("target") || "nmap.org";

    const dashboardData = await this.scanService.getLatestScanDashboard(target);
    if (!dashboardData) {
      return Response.json({ message: "No historical traces found." }, { status: 404 });
    }

    return Response.json(dashboardData);
  };

  handleWebhook = async (req: Request): Promise<Response> => {
    try {
      const body = (await req.json()) as RadarWebhookRequest;

      if (body.status === "completed" || body.event?.includes("finished")) {
        const scanId = body.payload?.scanId;
        if (scanId) {
          // Se ejecuta en background de forma segura, el webhook retorna de una
          this.scanService
            .enrichScanIPsInBulk(Number(scanId))
            .catch((err) =>
              console.error(`[CRITICAL] Error en el worker de enriquecimiento masivo:`, err),
            );
        }
        this.apiEvents.emit("radar_event", body);
        return new Response("OK", { status: 200 });
      }

      const payload = body.payload as EventSubdomainAnalisys;

      const scoringTarget: AnalyzedTarget = {
        scanId: payload.scanId,
        host: payload.target,
        ip: payload.ip || "0.0.0.0",
        url: payload.http_intel?.protocol
          ? `http://${payload.target}`
          : `https://${payload.target}`,
        status_code: payload.http_intel?.status || 0,
        title: null,
        webserver: payload.webserver || payload.http_intel?.server || null,
        cdn: null,
        priority: 0,
        infra_type: 0,
        action: payload.total_stages_executed,
        asn: null,
        asn_owner: null,
        country: null,
        http_intel: payload.http_intel || {
          protocol: null,
          status: 0,
          security: { hsts: false, csp: false, xfo: false, nosniff: false },
          server: payload.webserver,
          poweredBy: null,
          cookies: false,
          attempts: [],
        },
        http_stack: [] as Technology[],
        open_ports: payload.open_ports || ([] as OpenPort[]),
        vulnerabilities: [],
        infra_status: null,
        app_status: 0,
        whois: {
          registrar: null,
          creationDate: null,
          expirationDate: null,
          nameServers: [],
          status: [],
          emails: null,
          raw: "",
        },
        query: null,
        hosting: false,
        proxy: false,
        reverse: null,
        asname: null,
        as: null,
        org: null,
        regionName: null,
        status: null,
        message: null,
        isProxy: false,
        isCloud: false,
        whois_raw: null,
      };

      const priorityCalculated = calculatePriority(scoringTarget);
      const statusCalculated = calculateStatus(scoringTarget);

      const { serverInfo, techSummary } = getServerInfo(
        scoringTarget,
        scoringTarget.http_intel,
        scoringTarget.http_stack,
      );

      const nmapServerVersion =
        scoringTarget.open_ports.find((p) => p.port === 80 || p.port === 443)?.version || null;
      const isTrustful = isServerInfoTrustful(scoringTarget.webserver, nmapServerVersion);

      const enrichedResponse = {
        ...body,
        payload: {
          ...payload,
          priority: priorityCalculated,
          app_status: statusCalculated,
          analysis: {
            serverInfo,
            techSummary,
            isServerTrustful: isTrustful,
          },
        },
      };

      // 5. EMISIÓN SSE EN TIEMPO REAL
      this.apiEvents.emit("radar_event", enrichedResponse);

      await this.scanService.saveWebhookTarget(payload.scanId, scoringTarget, {
        priority: priorityCalculated,
        appStatus: statusCalculated,
        isServerTrustful: !!isTrustful,
      });
      return new Response("OK", { status: 200 });
    } catch (error) {
      console.error("[Webhook Error]:", error);
      return new Response("Bad Request", { status: 400 });
    }
  };

  // GET /api/events (SSE Stream)
  streamEvents = (req: Request): Response => {
    let heartbeatTimer: Timer;
    const openConnectionsRef = this.openConnections;

    const stream = new ReadableStream({
      start(controller) {
        openConnectionsRef.add(controller);
        controller.enqueue(`data: {"status":"connected"}\n\n`);

        heartbeatTimer = setInterval(() => {
          try {
            controller.enqueue(":\n\n");
          } catch {
            clearInterval(heartbeatTimer);
          }
        }, 5000);
      },
      cancel(controller) {
        if (heartbeatTimer) clearInterval(heartbeatTimer);
        openConnectionsRef.delete(controller);
      },
    });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      },
    });
  };

  getCustomDelta = async (req: Request): Promise<Response> => {
    try {
      const body = await req.json(); // Importante: parsear el body si es una Request nativa

      const validationError = validateDeltaPayload(body);
      if (validationError) {
        return new Response(
          JSON.stringify({ error: "CONTRATO_VIOLADO", details: validationError }),
          {
            status: 400,
            headers: { "Content-Type": "application/json" },
          },
        );
      }

      const dto = body as CustomDeltaRequest;
      const deltaResults = await this.scanService.getHistoricalDelta(dto);

      // Formateo correcto de la respuesta JSON
      return new Response(
        JSON.stringify({
          success: true,
          count: deltaResults.length,
          scan_id: dto.currentScanId,
          compared_with: dto.previousScanId,
          data: deltaResults,
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    } catch (e) {
      console.error("DELTA_CONTROLLER_ERROR", String(e));
      return new Response(JSON.stringify({ error: "Internal Server Error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };
}
