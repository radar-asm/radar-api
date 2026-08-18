import { type ScanService } from "./service";
import type { AuthContext, RadarWebhookRequest } from "../types";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import { EventEmitter } from "node:events";
import { type DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";

export class ScanController {
  constructor(
    private deltaService: DeltaEngineService,
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Set<ReadableStreamDefaultController>,
    private orgController: OrganizationController,
  ) {}

  // POST /api/scan
  // POST /api/scan
  startScan = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const body = (await req.json()) as { target?: string };

      if (!body.target || !context?.tenantId || !context?.userId) {
        return new Response("Missing required fields", { status: 400 });
      }

      const dockerNetwork = process.env.RADAR_NETWORK || "bridge";
      const org = await this.orgController.findOrgByDomain(body.target);

      // CASO 1: Si no existe en el sistema O existe pero no ha sido verificada
      if (!org || !org.verified) {
        return Response.json(
          {
            error: "Forbidden",
            message: "La organización no existe o requiere verificación de propiedad.",
            requiresVerification: true, // TRIGGER para abrir el Modal en el Frontend
          },
          { status: 403 },
        );
      }

      // 1. Validar Pertenencia y Existencia en una sola llamada
      const userOrg = await this.orgController.findUserOrganizationByDomain(
        body.target,
        context.userId,
        context.tenantId
      );

      // Si no se encuentra la relación usuario-org: Denegar
      if (!userOrg) {
        return Response.json(
          {
            error: "Forbidden",
            message: "No perteneces a esta organización o el objetivo no ha sido registrado.",
            requiresVerification: false,
          },
          { status: 403 },
        );
      }

      // 3. Ejecutar el scan usando userOrg.organization_id (ID validado)
      const scanId = await this.scanService.startScan(
        context.tenantId,
        userOrg.organization_id,
        body.target,
      );

      const cmd = this.scanService.executeDockerScan(
        body.target,
        context.tenantId,
        userOrg.organization_id,
        dockerNetwork,
        scanId,
      );

      return Response.json({ status: "processing", target: body.target, cmd });
    } catch (e) {
      console.error("[ScanController.startScan] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  };
  // GET /api/scan/last
  getLastScan = async (req: Request, context: AuthContext): Promise<Response> => {
    if (!context) {
      return new Response("Bad Request", { status: 400 });
    }
    const urlObj = new URL(req.url);
    const target = urlObj.searchParams.get("target");

    const dashboardData = await this.scanService.getLatestScanDashboard(target, context.tenantId);

    return Response.json(dashboardData);
  };

  // POST /api/webhook
  handleWebhook = async (req: Request): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const orgId = url.searchParams.get("org_id");
      const numericOrgId = Number(orgId);

      const body = (await req.json()) as RadarWebhookRequest;
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);

      if (isNaN(numericOrgId) || isNaN(numericScanId)) {
        return new Response("Bad Request: Invalid ID format", { status: 400 });
      }

      // CASO 1: Escaneo finalizado
      if (body.status === "completed" || body.event?.includes("finished")) {
        if (scanId) {
          this.scanService
            .enrichScanIPsInBulk(Number(scanId))
            .then(async (): Promise<void> => {
              await this.deltaService.computeDelta(Number(scanId));
              this.apiEvents.emit("radar_event", { ...body, status: "completed" });
            })
            .catch((err): void =>
              console.error(`[CRITICAL] Fallo en background del Webhook (ScanId: ${scanId}):`, err),
            );
        }
        return new Response("OK", { status: 200 });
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

      // Emisión limpia al bus global de eventos
      this.apiEvents.emit("radar_event", enrichedResponse);

      await this.scanService.saveWebhookTarget(payload.scanId, scoringTarget, {
        priority: priorityCalculated,
        appStatus: statusCalculated,
        isServerTrustful: !!isTrustful,
      });

      return new Response("OK", { status: 200 });
    } catch (error) {
      console.error("[ScanController.handleWebhook] Error:", error);
      return new Response("Bad Request", { status: 400 });
    }
  }; // GET /api/events (SSE Stream)
  // GET /api/events (SSE Stream)
  streamEvents = (): Response => {
    let heartbeatTimer: Timer;
    let currentController: ReadableStreamDefaultController;

    const stream = new ReadableStream({
      start: (controller): void => {
        currentController = controller;
        // Solo registramos ESTA conexión en la lista activa
        this.openConnections.add(controller);

        // Handshake inicial de SSE
        controller.enqueue(`data: {"status":"connected"}\n\n`);

        // Heartbeat / Ping cada 5s para evitar timeout de proxies (Nginx/Cloudflare)
        heartbeatTimer = setInterval((): void => {
          try {
            controller.enqueue(":\n\n");
          } catch {
            clearInterval(heartbeatTimer);
            this.openConnections.delete(controller);
          }
        }, 5000);
      },
      cancel: (): void => {
        if (heartbeatTimer) clearInterval(heartbeatTimer);
        // LIMPIEZA ESPECÍFICA: Borra solo al cliente que cerró la conexión
        if (currentController) {
          this.openConnections.delete(currentController);
        }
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
  getHostDetailById = async (req: Request, context: AuthContext): Promise<Response> => {
    const url = new URL(req.url);
    const targetId = url.searchParams.get("scanId");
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
      console.error("[ScanController.getHostDetailById] Error:", e);
      return new Response("SERVER ERROR", { status: 500 });
    }
  };

  getScanById = async (req: Request, context: AuthContext): Promise<Response> => {
    const url = new URL(req.url);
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
      console.error("[ScanController.getScanById] Error:", e);
      return new Response("Something went wrong", { status: 500 });
    }
  };
}
