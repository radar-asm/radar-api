import { type ScanService } from "./service";
import type { AuthContext, RadarWebhookRequest } from "../types";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import { EventEmitter } from "node:events";
import { type DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";

export class ScanController {
  constructor(
    private deltaService: DeltaEngineService,
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Map<number, Set<ReadableStreamDefaultController>>,
    private orgController: OrganizationController,
  ) {}

  startScan = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const body = (await req.json()) as { target?: string; isOsintMode?: boolean };

      if (!body.target || !context?.tenantId || !context?.userId) {
        return Response.json(
          { error: "Bad Request", message: "Faltan campos obligatorios" },
          { status: 400 },
        );
      }

      const normalizedDomain = normalizeOrgDomain(body.target);
      if (!normalizedDomain) {
        return Response.json(
          { error: "Bad Request", message: "Dominio inválido" },
          { status: 400 },
        );
      }

      const isOsint = !!body.isOsintMode;
      let targetOrgId: number;

      // ====================
      // FLUJO 1: MODO OSINT
      // ====================
      if (isOsint) {
        // Busca la Org por dominio; si no existe, la crea con verified = 0
        // y la asocia al tenant actual en tenant_organizations.
        const unverifiedOrg = await this.orgController.findOrCreateUnverifiedOrg(
          normalizedDomain,
          context.tenantId,
          context.userId,
        );
        if (!unverifiedOrg)
          return Response.json({ error: "Internal Server Error" }, { status: 500 });
        targetOrgId = unverifiedOrg;
      }
      // =======================
      // FLUJO 2: MODO COMPLETO
      // =======================
      else {
        const org = await this.orgController.findOrgByDomain(body.target);
        if (!org || !org.verified) {
          return Response.json(
            {
              error: "Forbidden",
              message: "La organización no existe o requiere verificación de propiedad.",
              requiresVerification: true,
            },
            { status: 403 },
          );
        }

        const userOrg = await this.orgController.findUserOrganizationByDomain(
          normalizedDomain,
          context.userId,
          context.tenantId,
        );

        if (!userOrg) {
          return Response.json(
            {
              error: "Forbidden",
              message: "No pertenecés a esta organización o el objetivo no ha sido registrado.",
              requiresVerification: false,
            },
            { status: 403 },
          );
        }

        targetOrgId = userOrg.organization_id;
      }

      // ==========================================
      // EJECUCIÓN DEL ESCANEO (Común para ambos)
      // ==========================================
      const scanId = await this.scanService.startScan(
        context.tenantId,
        targetOrgId,
        body.target,
        context.userId,
      );

      const dockerNetwork = process.env.RADAR_NETWORK || "bridge";

      const cmd = this.scanService.executeDockerScan(
        body.target,
        context.tenantId,
        targetOrgId,
        dockerNetwork,
        scanId,
        isOsint,
      );

      return Response.json({ status: "processing", target: body.target, cmd });
    } catch (e) {
      console.error("[ScanController.startScan] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  };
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
  handleWebhook = async (req: Request, context: AuthContext | undefined): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const orgId = url.searchParams.get("org_id");
      const tenantIdFromQuery = url.searchParams.get("tenant_id");
      const tenantId =
        context?.tenantId ?? (tenantIdFromQuery ? Number(tenantIdFromQuery) : undefined);
      const numericOrgId = Number(orgId);
      const numericTenantId = typeof tenantId === "number" ? Number(tenantId) : NaN;

      if (isNaN(numericTenantId)) {
        return new Response("Not authorized", { status: 401 });
      }

      const body = (await req.json()) as RadarWebhookRequest;
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);

      if (isNaN(numericOrgId) || isNaN(numericScanId) || isNaN(numericTenantId)) {
        return new Response("Bad Request: Invalid ID format", { status: 400 });
      }

      if (body.status === "completed" || body.event?.includes("finished")) {
        if (scanId) {
          this.scanService
            .enrichScanIPsInBulk(Number(scanId))
            .then(async (): Promise<void> => {
              await this.deltaService.computeDelta(Number(scanId));
              const ownerUserId = await this.scanService.getScanOwnerUserId(Number(scanId));
              console.log("[SCAN COMPLETED]");
              this.apiEvents.emit("radar_event", {
                ...body,
                status: "completed",
                tenantId: numericTenantId,
                userId: ownerUserId,
              });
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

      // 🔒 3. Inyectamos tenantId y userId (si está disponible) en la data que emite el evento
      const ownerUserId = await this.scanService.getScanOwnerUserId(Number(payload.scanId));
      this.apiEvents.emit("radar_event", {
        ...enrichedResponse,
        tenantId: numericTenantId,
        userId: ownerUserId,
      });
      console.log(
        `[STREAM-TRACE 1] Webhook recibido. ScanId: ${payload.scanId} | OwnerUserId: ${ownerUserId} | TenantId: ${numericTenantId}`,
      );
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
  };

  streamEvents = (req: Request, context: AuthContext | undefined): Response => {
    if (!context?.tenantId || !context?.userId) {
      return new Response("Unauthorized", { status: 401 });
    }

    const userId = context.userId;
    let heartbeatTimer: Timer;
    let currentController: ReadableStreamDefaultController;

    const cleanup = (): void => {
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      if (currentController) {
        this.removeTenantController(userId, currentController);
      }
    };

    // 🚨 EL FIX: Escuchar la desconexión inmediata emitida por el navegador a nivel HTTP
    req.signal.addEventListener("abort", (): void => {
      console.log(`[STREAM-TRACE] Abort detectado para UserId: ${userId}. Limpiando socket...`);
      cleanup();
    });

    const stream = new ReadableStream({
      start: (controller): void => {
        currentController = controller;
        const existingConnections = this.openConnections.get(userId);
        if (existingConnections && existingConnections.size > 0) {
          existingConnections.forEach((prevController): void => {
            try {
              prevController.close();
            } catch (_) {
              // Ya estaba cerrado
            }
          });
          existingConnections.clear();
        } else {
          this.openConnections.set(userId, new Set());
        }
        this.openConnections.get(userId)!.add(controller);
        // 🚨 FIX 2: Log exacto de conexiones reales guardadas
        const activeCount = this.openConnections.get(userId)?.size || 0;
        console.log(
          `[STREAM-TRACE 2] Cliente SSE conectado. UserId: ${userId} | Conexiones activas: ${activeCount}`,
        );

        controller.enqueue(`data: {"status":"connected"}\n\n`);

        heartbeatTimer = setInterval((): void => {
          try {
            controller.enqueue(":\n\n");
          } catch {
            cleanup();
          }
        }, 5000);
      },
      cancel: (): void => {
        cleanup();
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

  private removeTenantController(
    tenantOrUserId: number,
    controller: ReadableStreamDefaultController,
  ): void {
    const controllers = this.openConnections.get(tenantOrUserId);
    if (controllers) {
      controllers.delete(controller);
      if (controllers.size === 0) {
        this.openConnections.delete(tenantOrUserId);
      }
    }
  }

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
