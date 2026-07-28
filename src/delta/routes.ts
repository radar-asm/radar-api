import { Router } from "../composition/router";
import { isPremium } from "../../middlewares/permision";
import { deltaController } from "../composition/container";

export function createDeltaRouter() {
  const router = new Router();

  // ==========================================
  // 🔒 RUTAS DELTAS (Premium)
  // ==========================================
  router.get("/api/delta/historic", async (req) => {
    const errorResponse = await isPremium(req);
    if (errorResponse) return errorResponse;
    return deltaController.getHistoricDelta(req);
  });

  router.post("/api/delta", async (req) => {
    const errorResponse = await isPremium(req);
    if (errorResponse) return errorResponse;
    return deltaController.getCustomDelta(req);
  });
  return router;
}
