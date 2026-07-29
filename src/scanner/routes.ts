import { Router } from "../composition/router";
import { requireAuth } from "../../middlewares/permision";
import { scanController } from "../composition/container";

export function createScannerRouter(): Router {
  const router = new Router();

  router.get("/api/events", async (req): Promise<Response> => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.streamEvents();
  });

  // ==========================================
  // 🔒 RUTAS SCANNER (Autenticado)
  // ==========================================
  router.post("/api/scan", async (req): Promise<Response> => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.startScan(req);
  });

  router.get("/api/scan/last", async (req): Promise<Response> => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getLastScan(req);
  });

  router.get("/api/scan/host", async (req): Promise<Response> => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getHostDetailById(req);
  });

  router.get("/api/scan", async (req): Promise<Response> => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getScanById(req);
  });
  router.post("/api/webhook", async (req): Promise<Response> => {
    return scanController.handleWebhook(req);
  });

  return router;
}
