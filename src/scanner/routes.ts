import { Database } from "bun:sqlite";
import { EventEmitter } from "node:events";
import { Router } from "../composition/router";
import { createContainer } from "../composition/container";
import { requireAuth } from "../../middlewares/permision";

export function createScannerRouter(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
): Router {
  const router = new Router();
  const { scanController } = createContainer(db, apiEvents, openConnections);

  router.get("/api/events", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.streamEvents(req);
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
