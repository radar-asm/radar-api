import { type ScanService } from "./service";
import type { AuthContext } from "../types";
import { sendToApiProccessedData } from "../../helpers/webhookapievent";
import { EventEmitter } from "node:events";
import { type DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { createHmac } from "node:crypto";
import { ALLOWED_ORIGIN } from "../composition/router";
import { parseRadarWebhook } from "../../helpers/webhookcontract";

export class ScanController {
  constructor(
    private deltaService: DeltaEngineService,
    private scanService: ScanService,
    private apiEvents: EventEmitter,
    private openConnections: Map<number, Set<ReadableStreamDefaultController>>,
    private orgController: OrganizationController,
  ) { }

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

      if (isOsint) {
        const unverifiedOrg = await this.orgController.findOrCreateUnverifiedOrg(
          normalizedDomain,
          context.tenantId,
          context.userId,
        );
        console.log("[IS OSINT MODE: GETTING UNVERIFIED ORG:]", { unverifiedOrg });
        if (!unverifiedOrg)
          return Response.json({ error: "Internal Server Error" }, { status: 500 });
        targetOrgId = unverifiedOrg;
      } else {
        // 1. Verificar si la organización global está validada (DNS/HTTP challenge)
        const org = await this.orgController.findOrgByDomain(body.target);
        console.log("[IS ORGANIZATION VERIFIED:", { org });
        if (!org?.verified) {
          return Response.json(
            {
              error: "Forbidden",
              message: "La organización no existe o requiere verificación de propiedad.",
              requiresVerification: true,
            },
            { status: 403 },
          );
        }

        console.log("[CHECKING USER MEMBERSHIP:]");
        // 2. Verificar membresía del usuario en la org
        const userOrg = await this.orgController.findUserOrganizationByDomain(
          normalizedDomain,
          context.userId,
          context.tenantId,
        );
        console.log("[USER MEMBERSHIP:]", { userOrg });
        if (!userOrg) {
          return Response.json(
            {
              error: "Forbidden",
              message: "No pertenecés a esta organización.",
              requiresVerification: false,
            },
            { status: 403 },
          );
        }
        console.log("[CHECKING USER ROLE]", userOrg.granted_role);

        if (userOrg.granted_role === "banned" || userOrg.granted_role === "viewer") {
          return Response.json(
            {
              error: "Error de permisos",
              message: "No tenés permiso para escanear esta organización.",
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

      const workerUrl = process.env.RADAR_WORKER_URL;
      const workerSecret = process.env.RADAR_WORKER_SECRET;
      const publicApiUrl = process.env.PUBLIC_API_URL;

      if (!workerUrl || !workerSecret || !publicApiUrl) {
        console.error("[ScanController.startScan] Worker configuration is incomplete");
        return Response.json({ error: "Scan worker is not configured" }, { status: 503 });
      }

      const workerPayload = {
        target: body.target,
        tenantId: context.tenantId,
        organizationId: targetOrgId,
        scanId,
        isOsintMode: isOsint,
        webhookUrl: `${publicApiUrl.replace(/\/$/, "")}/api/webhook?tenant_id=${context.tenantId}&org_id=${targetOrgId}`,
      };
      const serializedPayload = JSON.stringify(workerPayload);
      const timestamp = Math.floor(Date.now() / 1000).toString();
      const signature = createHmac("sha256", workerSecret)
        .update(`${timestamp}.${serializedPayload}`)
        .digest("hex");

      const workerResponse = await fetch(`${workerUrl.replace(/\/$/, "")}/api/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Radar-Timestamp": timestamp,
          "X-Radar-Signature": signature,
        },
        body: serializedPayload,
        signal: AbortSignal.timeout(10_000),
      });
      console.log({ workerResponse });

      if (!workerResponse.ok) {
        const workerError = await workerResponse.text();
        console.error(
          `[ScanController.startScan] Worker rejected scan (${workerResponse.status}): ${workerError}`,
        );
        return Response.json({ error: "Unable to dispatch scan to worker" }, { status: 502 });
      }

      return Response.json({ status: "processing", target: body.target, scanId });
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
    console.log("estoy en el webhook");
    try {
      console.log("[WEBHOOK STREAM Iniciando....:]");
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

      const body = parseRadarWebhook(await req.json());
      const scanId = body.payload?.scanId;
      const numericScanId = Number(scanId);
      console.log("webhook pasando por los IDS");
      if (isNaN(numericOrgId) || isNaN(numericScanId) || isNaN(numericTenantId)) {
        return new Response("Bad Request: Invalid ID format", { status: 400 });
      }

      const validScanContext = await this.scanService.belongsToTenantAndOrganization(
        numericScanId,
        numericTenantId,
        numericOrgId,
      );
      console.log("conexto validado", validScanContext);
      if (!validScanContext) {
        return new Response("Bad Request: Scan context mismatch", { status: 400 });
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
      return new Response("Bad Request", { status: 400 });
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

  getScanReport = async (req: Request, context: AuthContext): Promise<Response> => {
    if (!context?.tenantId || !context.userId) {
      return Response.json({ error: "No autorizado" }, { status: 401 });
    }

    const rawScanId = new URL(req.url).searchParams.get("scanId");
    const scanId = rawScanId ? Number(rawScanId) : NaN;
    if (!Number.isSafeInteger(scanId) || scanId <= 0) {
      return Response.json({ error: "scanId debe ser un entero positivo" }, { status: 400 });
    }

    try {
      const result = await this.scanService.generateScanReport(
        scanId,
        context.tenantId,
        context.userId,
        context.tenant_type,
      );
      if (result.kind === "not_found") {
        return Response.json({ error: "Scan no encontrado" }, { status: 404 });
      }
      if (result.kind === "forbidden") {
        return Response.json(
          { error: "Solo MSSP auditors o internal owners pueden exportar este informe" },
          { status: 403 },
        );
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
      return Response.json({ error: "No se pudo generar el informe" }, { status: 500 });
    }
  };
}
