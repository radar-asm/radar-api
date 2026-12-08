import { userController } from "../composition/container";
import { READ_ONLY_SAFE, Router } from "../composition/router";

export function createUserRouter(): Router {
  const router = new Router();

  router.get(
    "/api/user",
    async (req, context): Promise<Response> => {
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
      return userController.getUserById(req, context);
    },
    true,
  );
  router.get(
    "/api/my-organizations",
    async (req, context): Promise<Response> => {
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
      return userController.getTenantOrganizations(req, context);
    },
    true,
    false,
    { ...READ_ONLY_SAFE, allowViewer: true },
  );

  // ==========================================
  // 🔓 RUTAS PÚBLICAS
  // ==========================================
  router.post("/api/user/signup", (req): Promise<Response> => userController.register(req));
  router.post("/api/user/login", (req): Promise<Response> => userController.login(req));
  // router.get("/api/user/verify", async (req): Promise<Response> => userController.verifyEmail(req));
  return router;
}
