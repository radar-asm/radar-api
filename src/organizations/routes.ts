import { READ_ONLY_SAFE, Router } from "../composition/router";
import { requireOrgRole, requireTenantType } from "../../middlewares/orgrole";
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
  const companyInternalOnly = requireTenantType(["company_internal"]);
  const msspAuditorOnly = requireTenantType(["mssp_auditor"]);
  const rateLimit = createRateLimiter({ windowMs: 60_000, max: 60 });

  router.get(
    "/api/org/token",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });
      const result = msspAuditorOnly(req, context);
      if (!result.errorResponse) return Response.json({ error: "Invalid role" }, { status: 401 });
      try {
        // 1. Extraer el dominio desde los Query Params de la URL
        const url = new URL(req.url);
        const domain = url.searchParams.get("domain");

        if (!domain) {
          return Response.json(
            { error: "El parámetro 'domain' es requerido en la URL" },
            { status: 400 },
          );
        }

        // 2. Llamar a tu controlador/servicio de organizaciones
        const organization = await orgController.findOrgByDomainAndCreateOrgToken(domain);

        if (!organization) {
          return Response.json({ error: "Organización no encontrada" }, { status: 404 });
        }

        // 3. Devolver la información (incluyendo tokens o verificación)
        return Response.json(
          {
            success: true,
            data: organization,
          },
          { status: 200 },
        );
      } catch (error) {
        console.error("[GET /api/org/token Error]:", error);
        return Response.json({ error: "Error interno del servidor" }, { status: 500 });
      }
    },
    true,
  );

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

  //  Solo company_internal puede dar de alta / validar una Org
  router.post(
    "/api/org/validation",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const result = companyInternalOnly(req, context);
      if (result.errorResponse) return result.errorResponse;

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

  // Invitar auditor externo (Solo el owner de la Org puede disparar la invitación)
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
  // revoco la invitacion enviada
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

  // TAREA 1: Solo un MSSP_AUDITOR puede aceptar la invitación de acceso externo
  router.get(
    "/api/org/invite/accept",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const result = companyInternalOnly(req, context);
      if (result.errorResponse) return result.errorResponse;

      return orgController.acceptInvite(req, context);
    },
    true,
  );
  // rechaza invitacion
  router.post(
    "/api/org/invite/reject",
    async (req: Request, context): Promise<Response> => {
      const rl = rateLimit(req);
      if (rl) return rl;
      if (!context) return Response.json({ error: "No autorizado" }, { status: 401 });

      const result = companyInternalOnly(req, context);
      if (result.errorResponse) return result.errorResponse;

      return orgController.rejectInvite(req, context);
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
    READ_ONLY_SAFE,
  );

  return router;
}
