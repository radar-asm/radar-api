import { type ScanService } from "./service";
import type { AuthContext } from "../types";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import { EventEmitter } from "node:events";
import { type DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { ALLOWED_ORIGIN } from "../composition/router";
import { parseRadarWebhook } from "../../helpers/webhookcontract";
import { AppError, Errors, createErrorResponse } from '../../helpers/errorHelper';

export class ScanController {
  constructor(
    private deltaService: DeltaEngineService,
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Map<number, Set<ReadableStreamDefaultController>>,
    private orgController: OrganizationController, // la puedo eliminar esta dependencia
  ) { }

  startScan = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const body = (await req.json()) as { target?: string; isOsintMode?: boolean };

      if (!body.target || !context?.tenantId || !context?.userId) {
        return createErrorResponse("BAD_REQUEST", "Missing required fields.", 400);
      }

      const normalizedDomain = normalizeOrgDomain(body.target);
      if (!normalizedDomain) {
        return createErrorResponse("BAD_REQUEST", "Invalid Domain.", 400);
      }

      const isOsint = !!body.isOsintMode;

      // El servicio ahora ejecuta todo y devuelve el scanId o tira un error de negocio
      const scanId = await this.scanService.startScan(
        context.tenantId,
        body.target,
        isOsint,
        context,
        normalizedDomain,
        body,
        context.userId,
      );

      return Response.json({ status: "processing", target: body.target, scanId });

    } catch (e: any) {
      console.error("[ScanController.startScan] Error:", e);

      if (e instanceof AppError) {
        return createErrorResponse(e);
      }

      return createErrorResponse(Errors.InternalError());
    }
  };
  getLastScan = async (req: Request, context: AuthContext): Promise<Response> => {
    if (!context) {
      return createErrorResponse("BAD_REQUEST", "Bad request", 400)
    }
    const urlObj = new URL(req.url);
    const target = urlObj.searchParams.get("target");

    const dashboardData = await this.scanService.getLatestScanDashboard(target, context.tenantId);
    return Response.json(dashboardData);
  };

  // POST /api/webhook
  handleWebhook = async (req: Request, context: AuthContext | undefined): Promise<Response> => {
    console.log("estoy en el webhook");
    try {
      console.log("[WEBHOOK STREAM Iniciando....:]");
      const url = new URL(req.url);
      const orgId = url.searchParams.get("org_id");
      const tenantIdFromQuery = url.searchParams.get("tenant_id");
      const tenantId =context?.tenantId 
      const numericOrgId = Number(orgId);
      const numericTenantId = typeof tenantId === "number" ? Number(tenantId) : NaN;

      if (isNaN(numericTenantId) || tenantId!== Number(tenantIdFromQuery)) {
        return createErrorResponse("UNAUTHORIZED", "Not authorized", 401)
      }

      const body = parseRadarWebhook(await req.json());
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);
      console.log("webhook pasando por los IDS");

      if (isNaN(numericOrgId) || isNaN(numericScanId) || isNaN(numericTenantId)) {
        return createErrorResponse("BAD_REQUEST", "Bad Request: Invalid ID format", 400)
      }

      const validScanContext = await this.scanService.belongsToTenantAndOrganization(
        numericScanId,
        numericTenantId,
        numericOrgId,
      );
      console.log("conexto validado", validScanContext);
      if (!validScanContext) {
        return createErrorResponse("BAD_REQUEST", "Bad Request: Scan context mismatch", 400)
      }

      if (body.status === "completed" || body.event?.includes("finished")) {
        console.log("webhook completo o finalizado");
        if (scanId) {
          this.scanService
            .enrichScanIPsInBulk(Number(scanId))
            .then(async (): Promise<void> => {
              await this.scanService.finalizeScan(Number(scanId));
              await this.deltaService.computeDelta(Number(scanId));
              const ownerUserId = await this.scanService.getScanOwnerUserId(Number(scanId));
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
      console.log("Enviado a processar la data");
      const ownerUserId = await this.scanService.getScanOwnerUserId(Number(payload.scanId));
      console.log("[WEBHOOK: OwnerUserId]", ownerUserId);
      const savedResults = await this.scanService.saveWebhookTarget(payload.scanId, scoringTarget, {
        priority: priorityCalculated,
        appStatus: statusCalculated,
        isServerTrustful: !!isTrustful,
      });

      if (!savedResults) {
        return new Response("Stale webhook ignored", { status: 200 });
      }

      if (scoringTarget.analysis_phase === 3 || scoringTarget.analysis_state === "complete") {
        await this.scanService.saveHttpAttempts(
          payload.scanId,
          scoringTarget.host,
          scoringTarget.http_intel?.attempts || [],
        );
      }

      this.apiEvents.emit("radar_event", {
        ...enrichedResponse,
        payload: {
          ...enrichedResponse.payload,
          id: savedResults,
        },
        analysisState: scoringTarget.analysis_state ?? "partial",
        tenantId: numericTenantId,
        userId: ownerUserId,
      });
      console.log(
        `[STREAM-TRACE 1] Webhook recibido. ScanId: ${payload.scanId} | OwnerUserId: ${ownerUserId} | TenantId: ${numericTenantId}`,
      );

      return new Response("OK", { status: 200 });
    } catch (error) { 
      console.error("[ScanController.handleWebhook] Error:", error);
      return createErrorResponse("BAD_REQUEST", "Bad Request", 400)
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
            } catch {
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
        "Cache-Control": "no-cache, no-transform",
        "Content-Encoding": "identity",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
        "X-Content-Type-Options": "nosniff",
        "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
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
      return createErrorResponse("BAD_REQUEST", "Bad Request: Missing requiered info", 400)
    }
    try {
      const data = await this.scanService.getHostDetailById(Number(targetId), context.tenantId);

      console.log({ data });
      return new Response(
        JSON.stringify({
          success: true,
          data,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch (e) {
      console.error("[ScanController.getHostDetailById] Error:", e);
      return createErrorResponse("SERVER_ERROR", "SERVER ERROR", 500)
    }
  };

  getScanById = async (req: Request, context: AuthContext): Promise<Response> => {
    const url = new URL(req.url);
    const scanId = url.searchParams.get("scanId");
    if (!scanId || !context?.tenantId) {
      return createErrorResponse("BAD_REQUEST", "Bad Request: Missing requiered info", 400)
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
      return createErrorResponse("SERVER_ERROR", "Something went wrong", 500)
    }
  };

  getScanReport = async (req: Request, context: AuthContext): Promise<Response> => {
    if (!context?.tenantId || !context.userId) {
      return createErrorResponse("UNAUTHORIZED", "Unauthorized", 401)
    }

    const rawScanId = new URL(req.url).searchParams.get("scanId");
    const scanId = rawScanId ? Number(rawScanId) : NaN;
    if (!Number.isSafeInteger(scanId) || scanId <= 0) {
      return createErrorResponse("BAD_REQUEST", "Ilegal request", 400)
    }

    try {
      const result = await this.scanService.generateScanReport(
        scanId,
        context.tenantId,
        context.userId,
        context.tenant_type,
      );
      if (result.kind === "not_found") {
        return createErrorResponse("NOT_FOUND", "Scan not found", 404)
      }
      if (result.kind === "forbidden") {
        return createErrorResponse("UNAUTHORIZED", "you dont have enough permission", 403)
      }

      return new Response(Buffer.from(result.pdf), {
        status: 200,
        headers: {
          "Content-Type": "application/pdf",
          "Content-Disposition": `attachment; filename="${result.filename}"`,
          "Cache-Control": "private, no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch (error) {
      console.error("[ScanController.getScanReport] Error:", error);
      return createErrorResponse("SERVER_ERROR", "Something went wrong", 500)
    }
  };
}
