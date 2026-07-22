import { isValidUrl } from "../../helpers/isValidUrl";
import { requireAuth } from "../../middlewares/permision";
import type { OrganizationRow } from "../types";
import type { OrganizationService } from "./service";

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
      const { context } = await requireAuth(req);
    const auth = await requireAuth(req)
    if (auth.errorResponse) return auth.errorResponse;
      if (context?.role !== "company_internal") {
        return Response.json(
          {
            error: "forbidden",
            message: "Los consultores o tenants externos no tienen permiso para validar",
          },
          { status: 403 },
        );
      }

      const body = (await req.json()) as { domain?: string };
      if (!body.domain || typeof body.domain !== "string") {
        return Response.json(
          {
            error: "Bad Request",
            message: "El campo 'domain' es obligatorio",
          },
          { status: 400 },
        );
      }

      const isValidated = await this.service.execute(body.domain, context.tenantId);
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
}
