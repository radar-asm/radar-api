import { type ScanService } from "./service";
import type { AuthContext } from "../types";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { ALLOWED_ORIGIN } from "../composition/router";
import { parseRadarWebhook } from "../../helpers/webhookcontract";
import { AppError, ERROR, Errors, createErrorResponse } from "../../helpers/errorHelper";
import type { StreamService } from "./domain/services/streamService";

function parsePagination(url: URL): { page: number; limit: number } {
  const parsePositiveInteger = (value: string | null, fallback: number): number => {
    if (!value || !/^\d+$/.test(value)) return fallback;
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
  };

  return {
    page: parsePositiveInteger(url.searchParams.get("page"), 1),
    limit: Math.min(100, parsePositiveInteger(url.searchParams.get("limit"), 50)),
  };
}

export class ScanController {
  constructor(
    private scanService: ScanService,
    private streamService: StreamService,
  ) { }

  startScan = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const body = (await req.json()) as { target?: string; isOsintMode?: boolean };

      if (!body.target || !context?.tenantId || !context?.userId) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Missing required fields.", 400);
      }

      const normalizedDomain = normalizeOrgDomain(body.target);
      if (!normalizedDomain) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Invalid Domain.", 400);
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
    } catch (e) {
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
        return createErrorResponse(ERROR.BAD_REQUEST, "Bad request", 400);
      }
      const urlObj = new URL(req.url);
      const target = urlObj.searchParams.get("target");
      const { page, limit } = parsePagination(urlObj);

      const dashboardData = await this.scanService.getLatestScanDashboard(target, context.tenantId, page, limit);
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
    console.log("[WEBHOOK STREAM] 📥 Solicitud de webhook recibida desde AWS ECS");
    try {
      console.log("[WEBHOOK STREAM Iniciando....:]");
      const url = new URL(req.url);

      const tenantIdFromQuery = url.searchParams.get("tenant_id");
      const numericTenantId = Number(tenantIdFromQuery)

      const orgId = url.searchParams.get("org_id");
      const numericOrgId = Number(orgId);

      const body = parseRadarWebhook(await req.json());
      console.log("[WEBHOOK STREAM] 📦 Payload recibido:", JSON.stringify(body, null, 2));
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);

      const result = await this.scanService.handleWebhook({
        numericOrgId,
        numericScanId,
        numericTenantId,
        body,
        scanId,
      });
      if (result === "stale") {
        return new Response("Stale webhook ignored", { status: 200 });
      }
      console.log("[WEBHOOK STREAM] ✅ Webhook procesado exitosamente con resultado:", result);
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
      return createErrorResponse(Errors.UnauthorizedRole()); // O un 401 custom
    }

    const userId = context.userId;

    // 1. Pedimos el ReadableStream limpio al servicio
    const stream = this.streamService.createClientStream(userId);

    // 2. El controlador solo maneja el transporte HTTP y los headers
    req.signal.addEventListener("abort", (): void => {
      console.log(`[StreamController] Abort detectado para UserId: ${userId}`);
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

  getHostDetailById = async (req: Request, context: AuthContext): Promise<Response> => {
    const url = new URL(req.url);
    const targetId = url.searchParams.get("scanId");
    if (!targetId || !context) {
      return createErrorResponse(ERROR.BAD_REQUEST, "Bad Request: Missing requiered info", 400);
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
      return createErrorResponse(ERROR.INTERNAL_SERVER_ERROR, "SERVER ERROR", 500);
    }
  };

  getScanById = async (req: Request, context: AuthContext): Promise<Response> => {
    const url = new URL(req.url);
    const scanId = url.searchParams.get("scanId");
    const { page, limit } = parsePagination(url);
    if (!scanId || !context?.tenantId) {
      return createErrorResponse(ERROR.BAD_REQUEST, "Bad Request: Missing requiered info", 400);
    }
    try {
      const data = await this.scanService.getScanHostsForDelta(Number(scanId), context.tenantId, page, limit);
      return new Response(
        JSON.stringify({
          success: true,
          data,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch (e) {
      console.error("[ScanController.getScanById] Error:", e);
      return createErrorResponse(ERROR.INTERNAL_SERVER_ERROR, "Something went wrong", 500);
    }
  };

  getScanReport = async (req: Request, context: AuthContext): Promise<Response> => {
    if (!context?.tenantId || !context.userId) {
      return createErrorResponse(ERROR.UNAUTHORIZED, "Unauthorized", 401);
    }

    const rawScanId = new URL(req.url).searchParams.get("scanId");
    const scanId = rawScanId ? Number(rawScanId) : NaN;
    if (!Number.isSafeInteger(scanId) || scanId <= 0) {
      return createErrorResponse(ERROR.BAD_REQUEST, "Ilegal request", 400);
    }

    try {
      const result = await this.scanService.generateScanReport(
        scanId,
        context.tenantId,
        context.userId,
        context.tenant_type,
      );
      if (result.kind === "not_found") {
        return createErrorResponse(ERROR.NOT_FOUND, "Scan not found", 404);
      }
      if (result.kind === "forbidden") {
        return createErrorResponse(ERROR.UNAUTHORIZED, "you dont have enough permission", 403);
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
      return createErrorResponse(ERROR.INTERNAL_SERVER_ERROR, "Something went wrong", 500);
    }
  };
}
