import { isValidUrl } from "../../helpers/isValidUrl";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { isEmail } from "validator";
import type { GrantedRole, OrgAuthContext } from "../types";
import { type OrganizationService } from "./service";
import type { UserService } from "../users/service";
import { emailService } from "../../helpers/emailService";

export class OrganizationController {
  constructor(
    private service: OrganizationService,
    private userService: UserService,
  ) {}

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

  async validateOrg(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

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

  async validateOrgDns(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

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

      const isValidated = await this.service.executeDns(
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
        { error: "Bad Request", message: "Ocurrió un error durante la validación DNS" },
        { status: 400 },
      );
    } catch (e) {
      console.error("[OrganizationController.validateOrgDns] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async updateMember(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    const allowedRoles: GrantedRole[] = ["internal_owner", "external_auditor", "viewer", "banned"];

    try {
      if (!context) {
        return Response.json({ error: "No autenticado" }, { status: 401 });
      }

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

  async getAllMembers(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      const members = await this.service.getMembers(context.orgId, context.tenantId);
      return Response.json({ members }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.getAllMembers] Error:", e);
      return Response.json({ error: "Algo salió mal" }, { status: 500 });
    }
  }
  async addMember(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    const allowedRoles: GrantedRole[] = ["internal_owner", "external_auditor", "viewer", "banned"];

    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      const body = (await req.json()) as { email?: string; role?: GrantedRole };

      if (!body.email || typeof body.email !== "string" || !isEmail(body.email)) {
        return Response.json(
          { error: "El campo 'email' es obligatorio y debe ser un email válido." },
          { status: 400 },
        );
      }

      if (!body.role || typeof body.role !== "string" || !allowedRoles.includes(body.role)) {
        return Response.json(
          { error: "El campo 'role' es obligatorio y debe ser un role válido." },
          { status: 400 },
        );
      }

      const invitedEmail = body.email.trim().toLowerCase();
      const targetUser = await this.userService.findUserByEmail(invitedEmail);
      if (!targetUser) {
        return Response.json(
          { error: "Usuario no encontrado", message: "No existe ningún usuario con ese email." },
          { status: 404 },
        );
      }

      const added = await this.service.addMember(
        context.tenantId,
        context.orgId,
        targetUser.id,
        body.role,
        context.userId,
      );

      if (!added) {
        return Response.json(
          { error: "No se pudo agregar el miembro a la organización." },
          { status: 400 },
        );
      }

      return Response.json(
        { message: "Miembro agregado correctamente a la organización." },
        { status: 200 },
      );
    } catch (error) {
      console.error("[OrganizationController.addMember] Error:", error);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async inviteMember(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    const allowedRoles: GrantedRole[] = ["internal_owner", "external_auditor", "viewer", "banned"];

    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      const body = (await req.json()) as { email?: string; role?: GrantedRole };

      if (!body.email || typeof body.email !== "string" || !isEmail(body.email)) {
        return Response.json(
          { error: "El campo 'email' es obligatorio y debe ser un email válido." },
          { status: 400 },
        );
      }

      if (!body.role || typeof body.role !== "string" || !allowedRoles.includes(body.role)) {
        return Response.json(
          { error: "El campo 'role' es obligatorio y debe ser un role válido." },
          { status: 400 },
        );
      }

      const invitedEmail = body.email.trim().toLowerCase();

      const created = await this.service.createInvitation(
        context.tenantId,
        context.orgId,
        invitedEmail,
        body.role,
        context.userId,
      );

      if (!created) {
        return Response.json({ error: "No se pudo crear la invitación." }, { status: 500 });
      }

      // Send invitation email with accept link
      try {
        const acceptUrl = `${process.env.APP_URL || `http://localhost:${process.env.PORT || 8080}`}/api/org/invite/accept?token=${created.token}`;
        await emailService.sendInvitationEmail(invitedEmail, created.token, acceptUrl);
      } catch (e) {
        console.error("[OrganizationController.inviteMember] Failed to send invite email", e);
      }

      return Response.json({ message: "Invitación enviada." }, { status: 200 });
    } catch (error) {
      console.error("[OrganizationController.inviteMember] Error:", error);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async acceptInvite(
    req: Request,
    context: import("../types").AuthContext | undefined,
  ): Promise<Response> {
    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }
    try {
      const body = (await req.json()) as { token?: string };
      const token = body.token || new URL(req.url).searchParams.get("token");
      if (!token || typeof token !== "string") {
        return Response.json({ error: "Token requerido" }, { status: 400 });
      }

      const accepted = await this.service.acceptInvitation(token, context.userId);
      if (!accepted) {
        return Response.json({ error: "Invalid or expired token" }, { status: 400 });
      }
      return Response.json({ message: "Invitación aceptada" }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.acceptInvite] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }
}
