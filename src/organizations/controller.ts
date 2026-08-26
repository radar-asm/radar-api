import { isValidUrl } from "../../helpers/isValidUrl";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import type { AuthContext, GrantedRole, OrganizationRow, OrgAuthContext } from "../types";
import { z } from "zod";
import { type OrganizationService } from "./service";
import type { UserService } from "../users/service";
import { emailService } from "../../helpers/emailService";

export class OrganizationController {
  constructor(
    private service: OrganizationService,
    private userService: UserService,
  ) {}

  async findOrgByDomain(domain: string): Promise<OrganizationRow | null> {
    try {
      if (!domain) return null;
      const rootDomain = normalizeOrgDomain(domain);
      if (!rootDomain) return null;
      return await this.service.findOrg(rootDomain);
    } catch (e) {
      console.error("[findOrgByDomain Error]:", e);
      return null;
    }
  }
  async findOrgByDomainOrCreate(inputTarget: string): Promise<number | null> {
    if (!inputTarget) return null;

    const targetClean = inputTarget.trim();
    if (!isValidUrl(targetClean)) {
      return null;
    }

    try {
      const rootDomain = normalizeOrgDomain(targetClean);
      if (!rootDomain) {
        return null;
      }

      const orgId = await this.service.findOrCreateOrganization(rootDomain);
      return Number(orgId);
    } catch (e) {
      console.error("[OrganizationController Error]:", e);
      return null;
    }
  }

  async findUserOrganizationByDomain(domain: string, userId: number, tenantId: number) {
    try {
      const user = await this.service.findUserOrganizationByDomain(domain, userId, tenantId);
      return user;
    } catch (e) {
      /* handle error */
      console.error("[OrganizationController Error]:", e);
      return null;
    }
  }
  async validateOrg(req: Request, context: AuthContext | undefined): Promise<Response> {
    if (!context?.userId || !context?.tenantId) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      const body = (await req.json()) as {
        domain?: string;
        method?: "dns" | "http";
        demoBypass?: boolean;
      };

      if (!body.domain) {
        return Response.json(
          {
            error: "Bad Request",
            message: "El campo 'domain' es obligatorio",
          },
          {
            status: 400,
          },
        );
      }

      const domain = normalizeOrgDomain(body.domain);
      if (!domain) {
        return Response.json(
          {
            error: "Bad Request",
            message: "Dominio inválido",
          },
          {
            status: 400,
          },
        );
      }

      const org = await this.findOrgByDomainOrCreate(domain);
      const method = body.method || "dns";
      console.log({ org, domain }, body.domain, "validation post org creation");
      const isValidated = await this.service.validateOwnership({
        domain,
        tenantId: context.tenantId,
        userId: context.userId,
        method,
        demoBypass: body.demoBypass || process.env.DEMO_MODE === "true",
      });
      console.log(
        { isValidated },
        context.tenantId,
        context.userId,
        method,
        body.demoBypass,
        "validation",
      );
      if (isValidated) {
        return Response.json(
          {
            message: "La Organización se validó exitosamente",
            domain,
          },
          {
            status: 200,
          },
        );
      }

      return Response.json(
        {
          error: "Verification Failed",
          message: `No se pudo verificar el reto ${method.toUpperCase()} para ${domain}.`,
        },
        {
          status: 400,
        },
      );
    } catch (e) {
      console.error("[OrganizationController.validateOrg] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async updateMember(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    const allowedRoles: GrantedRole[] = ["internal_owner", "external_auditor", "viewer", "banned"];

    try {
      if (!context) {
        return Response.json(
          {
            error: "No autenticado",
            details: "No autenticado",
          },
          {
            status: 401,
          },
        );
      }

      const UpdateSchema = z.object({
        targetUserId: z.number().int().positive(),
        newRole: z.enum(["internal_owner", "external_auditor", "viewer", "banned"]),
      });

      const parsed = UpdateSchema.safeParse(await req.json());
      if (!parsed.success) {
        return Response.json(
          {
            error: "Bad Request",
            details: parsed.error.flatten(),
          },
          {
            status: 400,
          },
        );
      }

      const { targetUserId, newRole } = parsed.data;

      const updated = await this.service.updateMemberRole(
        context.tenantId,
        context.orgId,
        targetUserId,
        newRole as GrantedRole,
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
    const allowedRoles: GrantedRole[] = ["external_auditor", "viewer", "banned"];

    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      const AddSchema = z
        .object({
          orgId: z.number().int().positive(),
          email: z.string().email(),
          role: z.enum(["internal_owner", "external_auditor", "viewer", "banned"]),
        })
        .strict();

      const parsed = AddSchema.safeParse(await req.json());
      if (!parsed.success) {
        return Response.json(
          { error: "Bad Request", details: parsed.error.flatten() },
          { status: 400 },
        );
      }

      if (parsed.data.orgId !== context.orgId) {
        return Response.json(
          { error: "Forbidden", message: "El orgId no coincide con el contexto autenticado." },
          { status: 403 },
        );
      }

      const invitedEmail = parsed.data.email.trim().toLowerCase();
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
        parsed.data.role as GrantedRole,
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
    const allowedRoles: GrantedRole[] = ["external_auditor", "viewer"];

    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    const InviteSchema = z
      .object({
        orgId: z.number().int().positive(),
        email: z.string().email(),
        role: z.enum(["internal_owner", "external_auditor", "viewer", "banned"]),
      })
      .strict();

    try {
      const parsed = InviteSchema.safeParse(await req.json());
      if (!parsed.success) {
        return Response.json(
          { error: "Bad Request", details: parsed.error.flatten() },
          { status: 400 },
        );
      }

      if (parsed.data.orgId !== context.orgId) {
        return Response.json(
          { error: "Forbidden", message: "El orgId no coincide con el contexto autenticado." },
          { status: 403 },
        );
      }
      const invitedEmail = parsed.data.email.trim().toLowerCase();

      const created = await this.service.createInvitation(
        context.tenantId,
        context.orgId,
        invitedEmail,
        parsed.data.role as GrantedRole,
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

      return Response.json({ message: "Invitación enviada." }, { status: 201 });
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
      const AcceptSchema = z.object({ token: z.string().min(10).optional() }).strict();
      const parsed = AcceptSchema.safeParse(await req.json().catch((): object => ({})));
      const tokenFromQuery: string | null = new URL(req.url).searchParams.get("token");
      const token = parsed.success && parsed.data.token ? parsed.data.token : tokenFromQuery;
      if (!token || typeof token !== "string") {
        return Response.json({ error: "Token requerido" }, { status: 400 });
      }

      const user = await this.userService.getUserById(context.userId);
      if (!user) {
        return Response.json({ error: "Usuario no encontrado" }, { status: 404 });
      }

      const accepted = await this.service.acceptInvitation(token, context.userId, user.email);
      if (!accepted) {
        return Response.json({ error: "Invalid or expired token" }, { status: 400 });
      }
      return Response.json({ message: "Invitación aceptada" }, { status: 200 });
    } catch (error: any) {
      console.error("[OrganizationController.acceptInvite] Error:", error);
      if (error.name === "NotFoundError") {
        return Response.json({ error: "Invitación no encontrada" }, { status: 404 });
      }
      if (error.name === "ForbiddenError") {
        return Response.json({ error: "Forbidden", message: error.message }, { status: 403 });
      }
      if (error.name === "InvalidStateError") {
        return Response.json({ error: "Conflict", message: error.message }, { status: 409 });
      }
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async listInvites(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) return Response.json({ error: "No autenticado" }, { status: 401 });
    if (context.orgRole !== "internal_owner") {
      return Response.json({ error: "Forbidden" }, { status: 403 });
    }
    try {
      const invites = await this.service.listPendingInvitations(context.tenantId, context.orgId);
      return Response.json({ invites }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.listInvites] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async revokeInvite(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) return Response.json({ error: "No autenticado" }, { status: 401 });
    if (context.orgRole !== "internal_owner") {
      return Response.json({ error: "Forbidden" }, { status: 403 });
    }

    const RevokeSchema = z.object({ token: z.string().min(5) }).strict();
    const parsed = RevokeSchema.safeParse(await req.json());
    if (!parsed.success) {
      return Response.json(
        { error: "Bad Request", details: parsed.error.flatten() },
        { status: 400 },
      );
    }

    try {
      await this.service.revokeInvitationByToken(
        parsed.data.token,
        context.tenantId,
        context.orgId,
      );
      return Response.json({ message: "Invitación revocada" }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.revokeInvite] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async rejectInvite(
    req: Request,
    context: import("../types").AuthContext | undefined,
  ): Promise<Response> {
    if (!context) return Response.json({ error: "No autenticado" }, { status: 401 });

    const RejectSchema = z.object({ token: z.string().min(5) }).strict();
    const parsed = RejectSchema.safeParse(await req.json());
    if (!parsed.success) {
      return Response.json(
        { error: "Bad Request", details: parsed.error.flatten() },
        { status: 400 },
      );
    }

    try {
      const user = await this.userService.getUserById(context.userId);
      if (!user) return Response.json({ error: "Usuario no encontrado" }, { status: 404 });
      await this.service.rejectInvitation(parsed.data.token, user.email);
      return Response.json({ message: "Invitación rechazada" }, { status: 200 });
    } catch (error: any) {
      console.error("[OrganizationController.rejectInvite] Error:", error);
      if (error.name === "NotFoundError") {
        return Response.json({ error: "Invitación no encontrada" }, { status: 404 });
      }
      if (error.name === "ForbiddenError") {
        return Response.json({ error: "Forbidden", message: error.message }, { status: 403 });
      }
      if (error.name === "InvalidStateError") {
        return Response.json({ error: "Conflict", message: error.message }, { status: 409 });
      }
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }
}
