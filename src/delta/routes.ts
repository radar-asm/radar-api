import { deltaController } from "../composition/container";
import { Router } from "../composition/router";

export function createDeltaRouter(): Router {
  const router = new Router();
  // ==========================================
  // 🔒 RUTAS DELTAS (Autenticado + Premium)
  // Both delta routes only read data (POST /api/delta is a filtered query).
  // ==========================================
  router.get(
    "/api/delta/historic",
    async (req, context): Promise<Response> => deltaController.getHistoricDelta(req, context!),
    true,
    true,
  );

  router.get(
    "/api/delta/summary",
    async (req, context): Promise<Response> =>
      deltaController.getInfrastructureSummary(req, context!),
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
