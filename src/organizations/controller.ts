import { isValidUrl } from "../../helpers/isValidUrl";
import { requireAuth } from "../../middlewares/permision";
import type { GrantedRole } from "../types";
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

  async validateOrg(req: Request) {
    try {
      const auth = await requireAuth(req);
      if (auth.errorResponse) return auth.errorResponse;

      const body = (await req.json()) as { domain?: string; orgId: number };
      if (!body.domain || typeof body.domain !== "string") {
        return Response.json(
          {
            error: "Bad Request",
            message: "El campo 'domain' es obligatorio",
          },
          { status: 400 },
        );
      }
      if (!auth.context) {
        return Response.json(
          {
            error: "Bad Request",
            message: "No se encontro el usuario",
          },
          { status: 400 },
        );
      }
      const isValidated = await this.service.execute(
        body.domain,
        auth.context.tenantId,
        auth.context.userId,
      );
      console.log(isValidated)
      if (isValidated) {
        return Response.json(
          {
            message: "La Organizacion se valido exitosamente",
          },
          { status: 200 },
        );
      }
      return Response.json(
        {
          error: "Bad REquest",
          message: "Ocurrio un error durante la validacion de la organizacion",
        },
        { status: 400 },
      );
    } catch (e) {
      /* handle error */
      return Response.json({ error: "internal server Error" }, { status: 500 });
    }
  }

  async updateMember(req: Request) {
    try {
      const allowedRoles = ["internal_owner", "external_auditor", "viewer", "banned"];
      const { context, errorResponse } = await requireAuth(req);

      if (errorResponse) return errorResponse;
      if ((context?.role as GrantedRole) !== "internal_owner") {
        return Response.json(
          { error: "Solo el admin puede modificar el role de los usuarios" },
          { status: 403 },
        );
      }
      if (context) {
        const { targetUserId, newRole, orgId } = (await req.json()) as {
          targetUserId: number;
          newRole: GrantedRole;
          orgId: number;
        };

        const isNumber =
          typeof targetUserId === "number" && Number.isInteger(targetUserId) && targetUserId > 0;
        const isOrgIdNumber = typeof orgId === "number" && Number.isInteger(orgId) && orgId > 0;
        if (!isNumber || !isOrgIdNumber) {
          return Response.json(
            { error: "El targetUserId y organizationId debe ser un número entero válido." },
            { status: 400 },
          );
        }

        const isRoleValid = typeof newRole === "string" && allowedRoles.includes(newRole);
        if (!isRoleValid) {
          return Response.json({ error: "El 'newRole' no es válido" }, { status: 400 });
        }
        const updated = await this.service.updateMemberRole(
          context.tenantId,
          orgId,
          targetUserId,
          newRole,
        );
        return Response.json({ body: updated }, { status: 200 });
      }
    } catch (e) {
      /* handle error */
      console.error(e);
      return Response.json({ error: "algo salio mal" }, { status: 500 });
    }
  }
}
