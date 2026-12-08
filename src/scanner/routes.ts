import createRateLimiter from "../../middlewares/rateLimit";
import { scanController } from "../composition/container";
import { READ_ONLY_SAFE, Router } from "../composition/router";

export function createScannerRouter(): Router {
  const router = new Router();
  const rateLimit = createRateLimiter({ windowMs: 60_000, max: 5 });
  const reportRateLimit = createRateLimiter({ windowMs: 60_000, max: 3 });
  // ==========================================
  // 🔒 RUTAS SCANNER (Autenticado)
  // ==========================================
  // El tercer argumento `true` indica que la ruta requiere autenticación.

  router.get(
    "/api/events",
    (req, context): Response => scanController.streamEvents(req, context),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.post(
    "/api/scan",
    async (req, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      return scanController.startScan(req, context!);
    },
    true,
  );

  router.get(
    "/api/scan/current-active",
    async (req, context): Promise<Response> => scanController.getCurrentActiveScan(req, context!),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.get(
    "/api/scan/last", //dashboard
    async (req, context): Promise<Response> => scanController.getLastScan(req, context!),
    true,
    false,
    { ...READ_ONLY_SAFE, allowViewer: true },
  );

  router.get(
    "/api/scans/my-organizations",
    async (req, context): Promise<Response> => scanController.getMyOrganizations(req, context!),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.get(
    "/api/scan/host",
    async (req, context): Promise<Response> => scanController.getHostDetailById(req, context!),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.get(
    "/api/scan/ips",
    async (req, context): Promise<Response> => scanController.getScanIpGroups(req, context!),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.get(
    "/api/scan/ip/hosts",
    async (req, context): Promise<Response> => scanController.getScanIpHosts(req, context!),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.get(
    "/api/scan/report",
    async (req, context): Promise<Response> => {
      const rl = reportRateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      return scanController.getScanReport(req, context);
    },
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.get(
    "/api/scan", //delta log by scan id
    async (req, context): Promise<Response> => scanController.getScanById(req, context!),
    true,
    false,
    READ_ONLY_SAFE,
  );

  router.post("/api/webhook", async (req): Promise<Response> => scanController.handleWebhook(req));

  return router;
}
