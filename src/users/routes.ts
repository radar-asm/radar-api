import { userController } from "../composition/container";
import { Router } from "../composition/router";

export function createUserRouter(): Router {
  const router = new Router();

  router.get(
    "/api/user",
    async (req, context): Promise<Response> => userController.getUserById(req),
    true,
  );

  // ==========================================
  // 🔓 RUTAS PÚBLICAS
  // ==========================================
  router.post("/api/user/signup", (req): Promise<Response> => userController.register(req));
  router.post("/api/user/login", (req): Promise<Response> => userController.login(req));
  router.get("/api/user/verify", async (req): Promise<Response> => userController.verifyEmail(req));
  return router;
}
