import { requireAuth } from "../../middlewares/permision";
import { userController } from "../composition/container";
import { Router } from "../composition/router";

export function createUserRouter(): Router {
  const router = new Router();

  router.get("/api/user", async (req): Promise<Response> => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return userController.getUserById(req);
  });
  // ==========================================
  // 🔓 RUTAS PÚBLICAS
  // ==========================================
  router.post("/api/user/signup", (req): Promise<Response> => userController.register(req));
  router.post("/api/user/login", (req): Promise<Response> => userController.login(req));
  return router;
}
