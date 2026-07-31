import { Router } from "../composition/router";
import { requireOrgRole } from "../../middlewares/orgrole";
import { orgController } from "../composition/container";
import { requireAuth } from "../../middlewares/permision";

export function createOrganizationRouter(): Router {
  const router = new Router();

  // 1. Instanciamos la función del middleware una sola vez afuera
  const ownerRoleMiddleware = requireOrgRole(["internal_owner"]);

  router.post("/api/org/validation", async (req: Request): Promise<Response> => {
    const { context, errorResponse } = await requireAuth(req);
    if (errorResponse || !context) {
      return errorResponse || Response.json({ error: "No autorizado" }, { status: 401 });
    }
    const result = await ownerRoleMiddleware(req, context);
    if (result.errorResponse) {
      return result.errorResponse;
    }
    return orgController.validateOrg(req, result.newContext);
  });

  router.post("/api/org/member/update", async (req: Request): Promise<Response> => {
    const { context, errorResponse } = await requireAuth(req);
    if (errorResponse || !context) {
      return errorResponse || Response.json({ error: "No autorizado" }, { status: 401 });
    }
    const result = await ownerRoleMiddleware(req, context);
    if (result.errorResponse) {
      return result.errorResponse;
    }
    return orgController.updateMember(req, result.newContext);
  });

  router.get("/api/org/members", async (req: Request): Promise<Response> => {
    const { context, errorResponse } = await requireAuth(req);
    if (errorResponse || !context) {
      return errorResponse || Response.json({ error: "No autorizado" }, { status: 401 });
    }
    const result = await ownerRoleMiddleware(req, context);
    if (result.errorResponse) {
      return result.errorResponse;
    }
    return orgController.getAllMembers(req, result.newContext);
  });

  router.post("/api/org/member/add", async (req: Request): Promise<Response> => {
    const { context, errorResponse } = await requireAuth(req);
    if (errorResponse || !context) {
      return errorResponse || Response.json({ error: "No autorizado" }, { status: 401 });
    }
    const result = await ownerRoleMiddleware(req, context);
    if (result.errorResponse) {
      return result.errorResponse;
    }
    return orgController.addMember(req, result.newContext);
  });
  return router;
}
