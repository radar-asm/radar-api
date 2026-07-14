import { Router } from "../composition/router";
import { EventEmitter } from "node:events";
import { Database } from "bun:sqlite";
import { createContainer } from "../composition/container";
import { isPremium } from "../../middlewares/permision";

export function createDeltaRouter(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
) {
  const router = new Router();
  const { deltaController } = createContainer(db, apiEvents, openConnections);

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
