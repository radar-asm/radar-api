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

    private scanService: ScanService,
    private openConnections: Map<number, Set<ReadableStreamDefaultController>>,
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
    try {
      if (!context) {
        return createErrorResponse("BAD_REQUEST", "Bad request", 400)
      }
      const urlObj = new URL(req.url);
      const target = urlObj.searchParams.get("target");

      const dashboardData = await this.scanService.getLatestScanDashboard(target, context.tenantId);
      return Response.json(dashboardData);
    } catch (error) {
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }

  };

  // POST /api/webhook
  handleWebhook = async (req: Request, context: AuthContext | undefined): Promise<Response> => {
    console.log("estoy en el webhook");
    try {
      console.log("[WEBHOOK STREAM Iniciando....:]");
      const url = new URL(req.url);

      const tenantIdFromQuery = url.searchParams.get("tenant_id");
      const tenantId = context?.tenantId
      const numericTenantId = typeof tenantId === "number" ? Number(tenantId) : NaN;

      const orgId = url.searchParams.get("org_id");
      const numericOrgId = Number(orgId);

      const body = parseRadarWebhook(await req.json());
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);

      const result = await this.scanService.handleWebhook({
        numericOrgId,
        tenantId,
        tenantIdFromQuery,
        numericScanId,
        numericTenantId,
        body,
        scanId
      })
      if (result === "stale") {
        return new Response("Stale webhook ignored", { status: 200 });
      }
      return new Response("OK", { status: 200 });
    } catch (error) {
      console.error("[ScanController.handleWebhook] Error:", error);

      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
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
