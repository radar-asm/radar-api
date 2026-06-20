import { EventEmitter } from "node:events";
import type { DeltaEngineService, ScanService } from "./service";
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
import { validateDeltaPayload } from "./deltaContract";
import { requireAuth } from "../../middlewares/permision";

export class ScanController {
  constructor(
    private deltaService: DeltaEngineService,
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Set<ReadableStreamDefaultController>,
  ) {}

  // POST /api/scan
  startScan = async (req: Request): Promise<Response> => {
    const {context,errorResponse}=await requireAuth(req)
    const body = (await req.json()) as {
      target?: string;
      organizationId: number;
      tenantId: number;
    };
    if (body.tenantId && body.tenantId!==context.tenantId) {
      return Response.json(errorResponse)
    }
    if (!body.target || !body.organizationId || !context.tenantId)
      return new Response("Missing requiered field", { status: 400 });

    const dockerNetwork = process.env.RADAR_NETWORK || "bridge";
    const cmd = this.scanService.executeDockerScan(
      body.target,
      context.tenantId,
      body.organizationId,
      dockerNetwork,
    );

    return Response.json({ status: "processing", target: body.target, comandoGenerado: cmd });
  };

  // GET /api/scan/last
  getLastScan = async (req: Request): Promise<Response> => {
  const {context}=await requireAuth(req)
  const urlObj = new URL(req.url);
    const target = urlObj.searchParams.get("target") || "nmap.org";

    const dashboardData = await this.scanService.getLatestScanDashboard(target,context.tenantId);
    if (!dashboardData) {
      return Response.json({ message: "No historical traces found." }, { status: 404 });
    }

    return Response.json(dashboardData);
  };

  handleWebhook = async (req: Request): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const tenantId = url.searchParams.get("tenant_id");
      const orgId = url.searchParams.get("org_id");
      const numericTenantId = Number(tenantId);
      const numericOrgId = Number(orgId);

      const body = (await req.json()) as RadarWebhookRequest;

      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);

      if (isNaN(numericTenantId) || isNaN(numericOrgId) || isNaN(numericScanId)) {
        console.warn("[WEBHOOK SECURITY ALERT] Se recibieron IDs no numéricos.");
        return new Response("Bad Request: Invalid ID format", { status: 400 });
      }
      if (scanId && tenantId && orgId) {
        try {
          await this.scanService.associateScanToCorporate(
            Number(scanId),
            Number(tenantId),
            Number(orgId),
          );
        } catch (dbErr) {
          console.error(
            `[WEBHOOK ERROR] No se pudo asociar el Scan ${scanId} al Tenant ${tenantId}:`,
            dbErr,
          );
        }
      }

      if (body.status === "completed" || body.event?.includes("finished")) {
        if (scanId) {
          this.scanService
            .enrichScanIPsInBulk(Number(scanId))
            .then(async () => {
              await this.deltaService.computeDelta(Number(scanId));
              this.apiEvents.emit("radar_event", { ...body, status: "completed" });
              console.log(
                `[WEBHOOK SUCCESS] Pipeline cerrado por completo para Scan ID: ${scanId}`,
              );
            })
            .catch((err) =>
              console.error(
                `[CRITICAL] Fallo en cadena de background del Webhook (ScanId: ${scanId}):`,
                err,
              ),
            );
        }
        this.apiEvents.emit("radar_event", body);
        return new Response("OK", { status: 200 });
      }

      const payload = body.payload as EventSubdomainAnalisys;
      console.warn("[PAYLOAD Id:]", payload.id);

      const scoringTarget: AnalyzedTarget = {
        scanId: payload.scanId,
        id: payload.id,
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
          analysis: { serverInfo, techSummary, isServerTrustful: isTrustful },
        },
      };

      // EMISIÓN SSE EN TIEMPO REAL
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

  getHostDetailById = async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const targetId = url.searchParams.get("scanId");
      const {context}=await requireAuth(req)
    if (!targetId) {
      return new Response("Bad Request", { status: 400 });
    }
    try {
      const data = await this.scanService.getHostDetailById(Number(targetId),context.tenantId);
      return new Response(
        JSON.stringify({
          success: true,
          data,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch (e) {
      console.error("[HOST-DETAIL-BY-ID-ERROR]", e);
      return new Response("SERVER ERROR", { status: 500 });
    }
  };

  getScanById = async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const {context}=await requireAuth(req)
    const scanId = url.searchParams.get("scanId");
    if (!scanId) {
      return new Response("Bad Request", { status: 400 });
    }
    try {
      const data = await this.scanService.getScanHostsForDelta(Number(scanId),context.tenantId);
      return new Response(
        JSON.stringify({
          success: true,
          data,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch (e) {
      /* handle error */

      console.error("[GET-SCAN-BY-ID]", e);
      return new Response("Something went wrong", { status: 500 });
    }
  };
}

export class DeltaController {
  constructor(private deltaService: DeltaEngineService) {}
  getCustomDelta = async (req: Request): Promise<Response> => {
    try {
      const body: unknown = await req.json();

      // Tu validador de seguridad se queda intacto para proteger los tipos
      const validationError = validateDeltaPayload(body);
      if (!validationError) {
        return new Response("Bad Request", { status: 400 });
      }

      // Le pasamos el control al servicio pasándole los IDs que vos definiste en tu interfaz
      const deltaResults = await this.deltaService.getFilteredChanges(
        body.currentScanId,
        body?.previousScanId,
        body?.filters,
      );

      return new Response(
        JSON.stringify({
          success: true,
          data: deltaResults,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch (e) {
      console.error("DELTA_CONTROLLER_ERROR", String(e));
      return new Response(JSON.stringify({ error: "Internal Server Error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };

  getHistoricDelta = async (req: Request): Promise<Response> => {
    try {
      const params: unknown = await req.json();
      if (
        params !== null &&
        typeof params === "object" &&
        "scanId" in params &&
        (typeof params.scanId === "number" || typeof params.scanId === "string")
      ) {
        const scanId = Number(params.scanId);
        console.log({ scanId });
        const historic = await this.deltaService.getLastsChanges(scanId);
        return new Response(JSON.stringify({ success: true, data: historic }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      } else {
        return new Response(JSON.stringify({ error: 400 }));
      }
    } catch (e) {
      /* handle error */
      console.error("[HISTORIC_DELTA_ERROR]:", e);
      return new Response(JSON.stringify({ error: e }));
    }
  };
}
