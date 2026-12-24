import { Router } from "../composition/router";
import { requireOrgRole } from "../../middlewares/orgrole";
import createRateLimiter from "../../middlewares/rateLimit";
import { orgController } from "../composition/container";

export function createOrganizationRouter(): Router {
  const router = new Router();

  const ownerRoleMiddleware = requireOrgRole(["internal_owner"]);
  const inventoryReadRoleMiddleware = requireOrgRole([
    "viewer",
    "internal_owner",
    "external_auditor",
  ]);
  const rateLimit = createRateLimiter({ windowMs: 60_000, max: 60 });

  router.get("/api/org/token", (): Response => new Response("Not Found", { status: 404 }));

  router.post(
    "/api/org",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      return orgController.findOrg(req);
    },
    true,
  );

  // The first organization member may claim ownership; subsequent claims must match the existing owner.
  router.post(
    "/api/org/validation",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      return orgController.validateOrg(req, context);
    },
    true,
    false,
    { allowViewer: true },
  );

  router.post(
    "/api/org/member/update",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) return result.errorResponse;

      return orgController.updateMember(req, result.newContext);
    },
    true,
  );

  router.get(
    "/api/org/members",
    async (req: Request, context): Promise<Response> => {
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) return result.errorResponse;

      return orgController.getAllMembers(req, result.newContext);
    },
    true,
  );

  router.post(
    "/api/org/member/add",
    async (req: Request, context): Promise<Response> => {
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) return result.errorResponse;

      return orgController.addMember(req, result.newContext);
    },
    true,
  );

  router.get(
    "/api/org/cve-inventory",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const authorization = await inventoryReadRoleMiddleware(req, context);
      if (authorization.errorResponse) return authorization.errorResponse;

      return orgController.getCveInventory(req, authorization.newContext);
    },
    true,
    false,
  );

  router.get(
    "/api/org/actionable-findings",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const authorization = await inventoryReadRoleMiddleware(req, context);
      if (authorization.errorResponse) return authorization.errorResponse;

      return orgController.getActionableFindings(req, authorization.newContext);
    },
    true,
    false,
  );


  router.get(
    "/api/org/infrastructure-map",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      const authorization = await inventoryReadRoleMiddleware(req, context);
      if (authorization.errorResponse) return authorization.errorResponse;
      return orgController.getInfrastructureMap(req, authorization.newContext);
    },
    true,
    false,
  );

  return router;
}
