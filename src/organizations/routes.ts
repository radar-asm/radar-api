import { Router } from "../composition/router";
import { requireOrgRole } from "../../middlewares/orgrole";
import { orgController } from "../composition/container";
import { requireAuth } from "../../middlewares/permision";
import type { UserRole } from "../types";



export function createOrganizationRouter(): Router {
  const router = new Router();

  // 1. Instanciamos la función del middleware una sola vez afuera
  const ownerRoleMiddleware = requireOrgRole(["internal_owner"]);

  router.post("/api/org/validation", async (req: Request): Promise<Response> => {
  const { context, errorResponse } = await requireAuth(req);
  if (errorResponse || !context) {
    return errorResponse || Response.json({ error: "No autorizado" }, { status: 401 });
  }

  // Se ejecuta el middleware tipado
  const result = await ownerRoleMiddleware(req, context);

  // TypeScript sabe que si 'errorResponse' existe, 'result.errorResponse' es de tipo Response
  if (result.errorResponse) {
    return result.errorResponse;
  }

  // Acá TypeScript SABE con 100% de certeza que result.newContext es OrgAuthContext
  return orgController.validateOrg(req, result.newContext);
});

  return router;
}