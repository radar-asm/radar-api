import { AppError, ERROR, Errors, createErrorResponse } from "../../helpers/errorHelper";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { parseRadarWebhook } from "../../helpers/webhookcontract";
import { ALLOWED_ORIGIN } from "../composition/router";
import type { AuthContext } from "../types";
import { parseScanHostFilters } from "./domain/scanFilters";
import { StartScanRequestSchema } from "./domain/scanRequest";
import type { StreamService } from "./domain/services/streamService";
import { type ScanService } from "./service";
import { verifyWebhookSignature } from "./webhookSignature";

type ScanHostFilterSet = NonNullable<ReturnType<typeof parseScanHostFilters>["filters"]>;

type ParsedScanQuery =
  | {
      ok: true;
      scanId: number;
      page: number;
      limit: number;
      filters: ScanHostFilterSet;
    }
  | { ok: false; errorResponse: Response };

type AccessibleScanResult = { ok: true; tenantId: number } | { ok: false; errorResponse: Response };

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
  ) {}

  private parseScanListQuery(
    url: URL,
    context: AuthContext | undefined,
    missingScanIdMessage = "Missing or invalid scanId",
  ): ParsedScanQuery {
    const scanId = Number(url.searchParams.get("scanId"));
    if (!context?.tenantId || !Number.isSafeInteger(scanId) || scanId <= 0) {
      return {
        ok: false,
        errorResponse: createErrorResponse(ERROR.BAD_REQUEST, missingScanIdMessage, 400),
      };
    }

    const { page, limit } = parsePagination(url);
    const parsedFilters = parseScanHostFilters(url.searchParams);
    if (parsedFilters.filters === null) {
      return {
        ok: false,
        errorResponse: createErrorResponse(ERROR.BAD_REQUEST, parsedFilters.error, 400),
      };
    }

    return {
      ok: true,
      scanId,
      page,
      limit,
      filters: parsedFilters.filters,
    };
  }

  private async resolveAccessibleScanTenantId(
    scanId: number,
    context: AuthContext,
  ): Promise<AccessibleScanResult> {
    const scanTenantId = await this.scanService.getAccessibleScanTenantId(
      scanId,
      context.tenantId,
      context.userId,
    );
    if (scanTenantId === null) {
      return {
        ok: false,
        errorResponse: createErrorResponse(ERROR.NOT_FOUND, "Scan not found", 404),
      };
    }
    return { ok: true, tenantId: scanTenantId };
  }

  private handleControllerError(tag: string, error: unknown): Response {
    console.error(`[ScanController.${tag}] Error:`, error);
    if (error instanceof AppError) {
      return createErrorResponse(error);
    }
    return createErrorResponse(Errors.InternalError());
  }

  startScan = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const parsedBody = StartScanRequestSchema.safeParse(await req.json());
      if (!parsedBody.success) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Invalid scan request.", 400);
      }
      const body = parsedBody.data;

      if (!context?.tenantId || !context?.userId) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Missing required fields.", 400);
      }

      const normalizedDomain = normalizeOrgDomain(body.target);
      if (!normalizedDomain) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Invalid Domain.", 400);
      }

      const isOsint = Boolean(body.isOsintMode);
      const scanBody = {
        target: body.target,
        ...(body.isOsintMode === undefined ? {} : { isOsintMode: body.isOsintMode }),
      };

      const startedScan = await this.scanService.startScan(
        context.tenantId,
        body.target,
        isOsint,
        context,
        normalizedDomain,
        scanBody,
        context.userId,
      );

      return Response.json({
        status: "processing",
        target: body.target,
        scanId: startedScan.scanId,
        organizationId: startedScan.organizationId,
        scanStatus: startedScan.status,
        createdAt: startedScan.createdAt,
      });
    } catch (error) {
      return this.handleControllerError("startScan", error);
    }
  };

  getLastScan = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      if (!context) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Bad request", 400);
      }
      const urlObj = new URL(req.url);
      const target = urlObj.searchParams.get("target");
      const rawOrganizationId = urlObj.searchParams.get("organizationId");
      const organizationId = rawOrganizationId === null ? undefined : Number(rawOrganizationId);
      if (
        organizationId !== undefined &&
        (!Number.isSafeInteger(organizationId) || organizationId <= 0)
      ) {
        return createErrorResponse(ERROR.BAD_REQUEST, "Invalid organizationId", 400);
      }

      const { page, limit } = parsePagination(urlObj);
      const parsedFilters = parseScanHostFilters(urlObj.searchParams);
      if (parsedFilters.filters === null) {
        return createErrorResponse(ERROR.BAD_REQUEST, parsedFilters.error, 400);
      }

      const dashboardData = await this.scanService.getLatestScanDashboard(
        target,
        context.tenantId,
        context.userId,
        page,
        limit,
        parsedFilters.filters,
        organizationId,
      );
      return Response.json(dashboardData);
    } catch (error) {
      return this.handleControllerError("getLastScan", error);
    }
  };

  getMyOrganizations = async (_req: Request, context: AuthContext): Promise<Response> => {
    if (!context?.tenantId || !context.userId) {
      return createErrorResponse(ERROR.UNAUTHORIZED, "Unauthorized", 401);
    }
    try {
      const data = await this.scanService.getMyLatestCompletedOrganizations(
        context.tenantId,
        context.userId,
      );
      return Response.json({ success: true, data });
    } catch (error) {
      return this.handleControllerError("getMyOrganizations", error);
    }
  };

  getCurrentActiveScan = async (_req: Request, context: AuthContext): Promise<Response> => {
    if (!context?.tenantId || !context.userId) {
      return createErrorResponse(ERROR.UNAUTHORIZED, "Unauthorized", 401);
    }

    try {
      const data = await this.scanService.getCurrentActiveScan(context.tenantId, context.userId);
      return Response.json({ success: true, data });
    } catch (error) {
      return this.handleControllerError("getCurrentActiveScan", error);
    }
  };

  handleWebhook = async (req: Request): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const rawBody = await req.text();
      const requestTarget = `${url.pathname}${url.search}`;
      const eventId = req.headers.get("X-Radar-Event-Id");
      console.info("[WEBHOOK] Received", {
        eventId,
        requestTarget,
        bodyBytes: Buffer.byteLength(rawBody),
        timestampPresent: Boolean(req.headers.get("X-Radar-Timestamp")),
        signaturePresent: Boolean(req.headers.get("X-Radar-Signature")),
        secretConfigured: Boolean(process.env.RADAR_WEBHOOK_SECRET),
      });
      const verification = verifyWebhookSignature({
        timestamp: req.headers.get("X-Radar-Timestamp"),
        eventId,
        signature: req.headers.get("X-Radar-Signature"),
        requestTarget,
        rawBody,
        secret: process.env.RADAR_WEBHOOK_SECRET,
      });
      if (!verification.valid) {
        console.warn("[WEBHOOK] Authentication failed", { eventId, requestTarget });
        return new Response("Unauthorized webhook", { status: 401 });
      }

      const numericTenantId = Number(url.searchParams.get("tenant_id"));
      const numericOrgId = Number(url.searchParams.get("org_id"));
      const body = parseRadarWebhook(JSON.parse(rawBody));
      const numericScanId = Number(body.payload.scanId);
      if (
        !Number.isSafeInteger(numericTenantId) ||
        numericTenantId <= 0 ||
        !Number.isSafeInteger(numericOrgId) ||
        numericOrgId <= 0 ||
        !Number.isSafeInteger(numericScanId) ||
        numericScanId <= 0
      ) {
        return new Response("Invalid webhook context", { status: 400 });
      }

      console.info("[WEBHOOK] Parsed event", {
        eventId: verification.eventId,
        event: body.event,
        scanId: numericScanId,
      });

      const queued = await this.scanService.enqueueWebhookEvent({
        eventId: verification.eventId,
        tenantId: numericTenantId,
        organizationId: numericOrgId,
        scanId: numericScanId,
        body,
      });

      if (!queued) {
        console.info("[WEBHOOK] Duplicate event ignored", { eventId: verification.eventId });
        void this.scanService.processPendingWebhookEvents();
        return new Response("Duplicate webhook ignored", { status: 200 });
      }

      void this.scanService.processPendingWebhookEvents();
      return new Response("Accepted", { status: 202 });
    } catch (error) {
      console.error("[WEBHOOK] Handler error", error instanceof Error ? error.name : typeof error);
      return this.handleControllerError("handleWebhook", error);
    }
  };

  streamEvents = (req: Request, context: AuthContext | undefined): Response => {
    if (!context?.tenantId || !context?.userId) {
      return createErrorResponse(Errors.UnauthorizedRole());
    }

    const userId = context.userId;
    const stream = this.streamService.createClientStream(userId);

    void this.scanService
      .replayLatestScanState(context.tenantId, userId)
      .catch((error: unknown): void => {
        console.error("[StreamController] No se pudo restaurar el estado del último scan:", error);
      });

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
      const data = await this.scanService.getHostDetailById(
        Number(targetId),
        context.tenantId,
        context.userId,
      );
      return Response.json({ success: true, data });
    } catch (error) {
      return this.handleControllerError("getHostDetailById", error);
    }
  };

  getScanById = async (req: Request, context: AuthContext): Promise<Response> => {
    const parsed = this.parseScanListQuery(new URL(req.url), context);
    if (!parsed.ok) {
      return parsed.errorResponse;
    }

    try {
      const access = await this.resolveAccessibleScanTenantId(parsed.scanId, context);
      if (!access.ok) {
        return access.errorResponse;
      }

      const data = await this.scanService.getScanHostsForDelta(
        parsed.scanId,
        access.tenantId,
        parsed.page,
        parsed.limit,
        parsed.filters,
      );
      return Response.json({ success: true, data });
    } catch (error) {
      return this.handleControllerError("getScanById", error);
    }
  };

  getScanIpGroups = async (req: Request, context: AuthContext): Promise<Response> => {
    const parsed = this.parseScanListQuery(new URL(req.url), context);
    if (!parsed.ok) {
      return parsed.errorResponse;
    }

    try {
      const access = await this.resolveAccessibleScanTenantId(parsed.scanId, context);
      if (!access.ok) {
        return access.errorResponse;
      }

      const data = await this.scanService.getScanIpGroups(
        parsed.scanId,
        access.tenantId,
        parsed.page,
        parsed.limit,
        parsed.filters,
      );
      return Response.json({ success: true, data });
    } catch (error) {
      return this.handleControllerError("getScanIpGroups", error);
    }
  };

  getScanIpHosts = async (req: Request, context: AuthContext): Promise<Response> => {
    const url = new URL(req.url);
    const ip = url.searchParams.get("ip")?.trim();
    if (!ip || ip.length > 45) {
      return createErrorResponse(ERROR.BAD_REQUEST, "Missing or invalid scanId or ip", 400);
    }

    const parsed = this.parseScanListQuery(url, context, "Missing or invalid scanId or ip");
    if (!parsed.ok) {
      return parsed.errorResponse;
    }

    try {
      const access = await this.resolveAccessibleScanTenantId(parsed.scanId, context);
      if (!access.ok) {
        return access.errorResponse;
      }

      const data = await this.scanService.getScanHostsByIp(
        parsed.scanId,
        ip,
        access.tenantId,
        parsed.page,
        parsed.limit,
        parsed.filters,
      );
      return Response.json({ success: true, data });
    } catch (error) {
      return this.handleControllerError("getScanIpHosts", error);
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
      return this.handleControllerError("getScanReport", error);
    }
  };
}
