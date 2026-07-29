import { isValidUrl } from "../../helpers/isValidUrl";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { isInternalOwner } from "../../middlewares/orgrole";
import type { AuthContext, GrantedRole, OrgAuthContext } from "../types";
import { type OrganizationService } from "./service";

export class OrganizationController {
  constructor(private service: OrganizationService) {}

  async findOrgByDomainOrCreate(inputTarget: string): Promise<number | null> {
    if (!inputTarget) return null;
    let targetClean = inputTarget.trim().toLowerCase();
    if (!targetClean.startsWith("http://") && !targetClean.startsWith("https://")) {
      targetClean = "https://" + targetClean;
    }
    if (!isValidUrl(targetClean)) {
      return null;
    }
    try {
      const urlObj = new URL(targetClean);
      let hostname = urlObj.hostname;
      if (hostname.startsWith("www.")) {
        hostname = hostname.substring(4);
      }
      const parts = hostname.split(".");
      let rootDomain = hostname;
      if (parts.length > 2) {
        const lastPart = parts[parts.length - 1];
        const secondToLastPart = parts[parts.length - 2];
        if (
          lastPart &&
          lastPart.length === 2 &&
          secondToLastPart &&
          secondToLastPart.length === 3
        ) {
          rootDomain = parts.slice(-3).join(".");
        } else {
          rootDomain = parts.slice(-2).join(".");
        }
      }
      const orgId = await this.service.findOrCreateOrganization(rootDomain);
      return Number(orgId);
    } catch (e) {
      console.error("[OrganizationController Error]:", e);
      return null;
    }
  }

  async validateOrg(req: Request, baseContext: AuthContext | undefined): Promise<Response> {
    if (!baseContext) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    // 2. Extraemos el contexto que SÍ tiene orgId y orgRole
    const context: OrgAuthContext = baseContext as OrgAuthContext;

    try {
      const body = (await req.json()) as { domain?: string };
      if (!body.domain) {
        return Response.json(
          { error: "Bad Request", message: "El campo 'domain' es obligatorio" },
          { status: 400 },
        );
      }
      const requestedDomain = normalizeOrgDomain(body.domain);
      const authorizedDomain = normalizeOrgDomain(context.orgDomain);

      if (!requestedDomain || requestedDomain !== authorizedDomain) {
        return Response.json(
          {
            error: "Bad Request",
            message:
              "El campo 'domain' es obligatorio o no coincide con el dominio de la organización",
          },
          { status: 400 },
        );
      }

      const isValidated = await this.service.execute(
        context.orgDomain,
        context.tenantId,
        context.userId,
      );

      if (isValidated) {
        return Response.json(
          { message: "La Organización se validó exitosamente" },
          { status: 200 },
        );
      }
      return Response.json(
        {
          error: "Bad Request",
          message: "Ocurrió un error durante la validación de la organización",
        },
        { status: 400 },
      );
    } catch (e) {
      console.error("[OrganizationController.validateOrg] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async updateMember(req: Request, baseContext: AuthContext | undefined): Promise<Response> {
    const allowedRoles: GrantedRole[] = ["internal_owner", "external_auditor", "viewer", "banned"];

    try {
      if (!baseContext) {
        return Response.json({ error: "No autenticado" }, { status: 401 });
      }

      // 1. Ejecutamos la guardia
      const result = await isInternalOwner(req, baseContext);
      if (result.errorResponse) {
        return result.errorResponse;
      }

      // 2. Reasignamos al contexto con orgId garantizado
      const context: OrgAuthContext = result.newContext;

      const { targetUserId, newRole } = (await req.json()) as {
        targetUserId: number;
        newRole: GrantedRole;
      };

      const isNumber =
        typeof targetUserId === "number" && Number.isInteger(targetUserId) && targetUserId > 0;

      // context.orgId ya fue validado como integer > 0 por el middleware 'requireOrgRole'
      if (!isNumber) {
        return Response.json(
          { error: "El targetUserId debe ser un número entero válido." },
          { status: 400 },
        );
      }

      const isRoleValid = typeof newRole === "string" && allowedRoles.includes(newRole);
      if (!isRoleValid) {
        return Response.json({ error: "El 'newRole' no es válido" }, { status: 400 });
      }

      const updated = await this.service.updateMemberRole(
        context.tenantId,
        context.orgId, // <--- Seguro, extraído e inmutable desde el middleware
        targetUserId,
        newRole,
      );

      return Response.json({ body: updated }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.updateMember] Error:", e);
      return Response.json({ error: "Algo salió mal" }, { status: 500 });
    }
  }

  async getAllMembers(req: Request, baseContext: AuthContext | undefined): Promise<Response> {
    if (!baseContext) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    // 1. Ejecutamos la guardia para extraer y validar orgId + rol
    const result = await isInternalOwner(req, baseContext);
    if (result.errorResponse) {
      return result.errorResponse;
    }

    // 2. Extraemos el contexto que SÍ tiene orgId y orgRole
    const context: OrgAuthContext = result.newContext;

    try {
      const members = await this.service.getMembers(context.orgId, context.tenantId);
      return Response.json({ members }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.getAllMembers] Error:", e);
      return Response.json({ error: "Algo salió mal" }, { status: 500 });
    }
  }
}
