import type { ScanService } from "./service";
import type { RadarWebhookRequest } from "../types";
import { validateDeltaPayload } from "./deltaContract";
import { requireAuth } from "../../middlewares/permision";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import { EventEmitter } from "node:events";
import type { DeltaEngineService } from "./deltaService";
import type { OrganizationController } from "../organizations/controller";

export class ScanController {
  constructor(
    private deltaService: DeltaEngineService,
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Set<ReadableStreamDefaultController>,
    private orgController: OrganizationController,
  ) {}

  // POST /api/scan
  startScan = async (req: Request): Promise<Response> => {
    try {
      console.info("EMPEZANDO ESCANEO");
      const { context } = await requireAuth(req);
      const body = (await req.json()) as {
        target?: string;
      };

      if (!body.target || !context) return new Response("Missing requiered field", { status: 400 });

      const dockerNetwork = process.env.RADAR_NETWORK || "bridge";
      const orgId = await this.orgController.findOrgByDomainOrCreate(body.target);
      if (!orgId) {
        return new Response("Invalid Or Missing URL", { status: 400 });
      }

      const scanId = await this.scanService.startScan(context.tenantId, orgId, body.target);
      console.log("IDS CREADOS: ", { orgId, scanId });

      const cmd = this.scanService.executeDockerScan(
        body.target,
        context.tenantId,
        orgId,
        dockerNetwork,
        scanId,
      );

      return Response.json({ status: "processing", target: body.target, cmd });
    } catch (e) {
      /* handle error */
      console.log(e);
      throw new Error();
    }
  };

  // GET /api/scan/last
  getLastScan = async (req: Request): Promise<Response> => {
    const { context } = await requireAuth(req);

    if (!context) {
      return new Response("Bad Request", { status: 400 });
    }
    const urlObj = new URL(req.url);
    const target = urlObj.searchParams.get("target");
    if (!target) return new Response("Bad Request", { status: 400 });

    const dashboardData = await this.scanService.getLatestScanDashboard(target, context.tenantId);

    return Response.json(dashboardData);
  };

  handleWebhook = async (req: Request): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const orgId = url.searchParams.get("org_id");
      const numericOrgId = Number(orgId);

      const body = (await req.json()) as RadarWebhookRequest;
      console.log("[DATO RECIBIDO VIA DOCKER:]", body);
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);

      if (isNaN(numericOrgId) || isNaN(numericScanId)) {
        console.warn("[WEBHOOK SECURITY ALERT] Se recibieron IDs no numéricos.");
        return new Response("Bad Request: Invalid ID format", { status: 400 });
      }

      if (body.status === "completed" || body.event?.includes("finished")) {
        console.info("WEBHOOK COMPLETED", body);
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

      const {
        enrichedResponse,
        payload,
        priorityCalculated,
        statusCalculated,
        isTrustful,
        scoringTarget,
      } = sendToApiProccessedData(body);
      // EMISIÓN SSE EN TIEMPO REAL
      this.apiEvents.emit("radar_event", enrichedResponse);
      console.log("[EMISION DE DATO VIA STREAMING:]", enrichedResponse);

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
        "Access-Control-Allow-Origin": "http://localhost:3000",
        "Access-Control-Allow-Credentials": "true",
      },
    });
  };

  getHostDetailById = async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const targetId = url.searchParams.get("scanId");
    const { context } = await requireAuth(req);
    if (!targetId || !context) {
      return new Response("Bad Request", { status: 400 });
    }
    try {
      const data = await this.scanService.getHostDetailById(Number(targetId), context.tenantId);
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
    const { context } = await requireAuth(req);
    const scanId = url.searchParams.get("scanId");
    if (!scanId || !context?.tenantId) {
      return new Response("Bad Request", { status: 400 });
    }
    try {
      const data = await this.scanService.getScanHostsForDelta(Number(scanId), context.tenantId);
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

      const validationError = validateDeltaPayload(body);
      if (!validationError) {
        return new Response("Bad Request", { status: 400 });
      }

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
      // 🟢 Extraemos los parámetros de la URL de Bun/Fetch nativo
      const context = await requireAuth(req);

      // Validamos que exista el parámetro
      const tenantId = Number(context.context?.tenantId);

      if (isNaN(tenantId)) {
        return new Response(JSON.stringify({ error: "tenantId debe ser un número válido" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      console.log({ tenantId });
      const historic = await this.deltaService.getLastsChanges(tenantId);

      return new Response(JSON.stringify({ success: true, data: historic }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    } catch (e: any) {
      console.error("[HISTORIC_DELTA_ERROR]:", e);
      // 🟢 Tip: e.message asegura que el error no viaje como un objeto vacío '{}'
      return new Response(JSON.stringify({ error: e.message || "Internal Error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };
}
