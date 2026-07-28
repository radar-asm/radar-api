import { Router } from "../composition/router";
import { requireAuth } from "../../middlewares/permision";
import { scanController } from "../composition/container";

export function createScannerRouter(): Router {
  const router = new Router();

  router.get("/api/events", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.streamEvents();
  });

  // ==========================================
  // 🔒 RUTAS SCANNER (Autenticado)
  // ==========================================
  router.post("/api/scan", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.startScan(req);
  });

  router.get("/api/scan/last", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getLastScan(req);
  });

  router.get("/api/scan/host", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getHostDetailById(req);
  });

  router.get("/api/scan", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getScanById(req);
  });
  router.post("/api/webhook", async (req) => {
    return scanController.handleWebhook(req);
  });

  return router;
}
