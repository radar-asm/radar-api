import { Router } from "../composition/router";
import { deltaController } from "../composition/container";

export function createDeltaRouter(): Router {
  const router = new Router();

  // ==========================================
  // 🔒 RUTAS DELTAS (Autenticado + Premium)
  // ==========================================
  router.get(
    "/api/delta/historic",
    async (req, context): Promise<Response> => deltaController.getHistoricDelta(req, context!),
    true,
    true,
  );

  router.post(
    "/api/delta",
    async (req, context): Promise<Response> => deltaController.getCustomDelta(req, context),
    true,
    true,
  );
  return router;
}
