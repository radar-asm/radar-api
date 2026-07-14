import { requireAuth } from "../../middlewares/permision";
import { createContainer } from "../composition/container";
import { Router } from "../composition/router";
import { EventEmitter } from "node:events";
import { Database } from "bun:sqlite";

export function createUserRouter(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
): Router {
  const { userController } = createContainer(db, apiEvents, openConnections);
  const router = new Router();

  router.get("/api/user", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return userController.getUserById(req);
  });
  // ==========================================
  // 🔓 RUTAS PÚBLICAS
  // ==========================================
  router.post("/api/user/signup", (req) => userController.register(req));
  router.post("/api/user/login", (req) => userController.login(req));
  return router;
}
