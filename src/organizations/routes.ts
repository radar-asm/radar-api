import { Router } from "../composition/router";
import { requireOrgRole } from "../../middlewares/orgrole";
import createRateLimiter from "../../middlewares/rateLimit";
import { orgController } from "../composition/container";

export function createOrganizationRouter(): Router {
  const router = new Router();

  // 1. Instanciamos la función del middleware una sola vez afuera
  const ownerRoleMiddleware = requireOrgRole(["internal_owner"]);
  const rateLimit = createRateLimiter({ windowMs: 60_000, max: 60 });

  router.post(
    "/api/org/validation",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
/*       const result = await ownerRoleMiddleware(req, context); */
      /* if (result.errorResponse) { */
      /*   return result.errorResponse; */
      /* } */
      return orgController.validateOrg(req, context);
    },
    true,
  );

  router.post(
    "/api/org/validation/dns",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) {
        return result.errorResponse;
      }
      return orgController.validateOrg(req, result.newContext);
    },
    true,
  );

  router.post(
    "/api/org/member/update",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) {
        return result.errorResponse;
      }
      return orgController.updateMember(req, result.newContext);
    },
    true,
  );

  router.get(
    "/api/org/members",
    async (req: Request, context): Promise<Response> => {
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) {
        return result.errorResponse;
      }
      return orgController.getAllMembers(req, result.newContext);
    },
    true,
  );

  router.post(
    "/api/org/member/add",
    async (req: Request, context): Promise<Response> => {
      if (!context) {
        return Response.json({ error: "No autorizado" }, { status: 401 });
      }
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) {
        return result.errorResponse;
      }
      return orgController.addMember(req, result.newContext);
    },
    true,
  );

  router.post(
    "/api/org/invite",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) return result.errorResponse;
      return orgController.inviteMember(req, result.newContext);
    },
    true,
  );

  router.get(
    "/api/org/invite/list",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) return result.errorResponse;
      return orgController.listInvites(req, result.newContext);
    },
    true,
  );

  router.post(
    "/api/org/invite/revoke",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      const result = await ownerRoleMiddleware(req, context);
      if (result.errorResponse) return result.errorResponse;
      return orgController.revokeInvite(req, result.newContext);
    },
    true,
  );

  router.post(
    "/api/org/invite/accept",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      return orgController.acceptInvite(req, context);
    },
    true,
  );

  router.post(
    "/api/org/invite/reject",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      return orgController.rejectInvite(req, context);
    },
    true,
  );
  return router;
}
