import { Router } from "../composition/router";
import { scanController } from "../composition/container";

export function createScannerRouter(): Router {
  const router = new Router();

  // ==========================================
  // 🔒 RUTAS SCANNER (Autenticado)
  // ==========================================

  router.get(
    "/api/events",
    async (req, context): Promise<Response> => scanController.streamEvents(req, context),
    true,
  );

  router.post(
    "/api/scan",
    async (req, context): Promise<Response> => scanController.startScan(req, context!),
    true,
  );

  router.get(
    "/api/scan/last",
    async (req, context): Promise<Response> => scanController.getLastScan(req, context!),
    true,
  );

  router.get(
    "/api/scan/host",
    async (req, context): Promise<Response> => scanController.getHostDetailById(req, context!),
    true,
  );

  router.get(
    "/api/scan",
    async (req, context): Promise<Response> => scanController.getScanById(req, context!),
    true,
  );

  router.post(
    "/api/webhook",
    async (req, context): Promise<Response> => scanController.handleWebhook(req, context),
  );

  return router;
}
