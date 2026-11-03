import { isValidUrl } from "../../helpers/isValidUrl";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import type { AuthContext, GrantedRole, OrganizationRow, OrgAuthContext } from "../types";
import { z } from "zod";
import { type OrganizationService } from "./service";
import type { UserService } from "../users/service";
import { emailService } from "../../helpers/emailService";
import { AppError, createErrorResponse, Errors } from '../../helpers/errorHelper';

export class OrganizationController {
  constructor(
    private service: OrganizationService,
    private userService: UserService,
  ) { }

  async findOrg(req: Request): Promise<Response> {
    try {
      const body = (await req.json()) as { domain: string };
      const domain = body.domain;
      console.log("[FIND ORG:]", domain);
      const org = await this.findOrgByDomainOrCreate(domain);
      console.log(org);
      if (!org) {
        return Response.json({ error: "Not Found" }, { status: 404 });
      }
      return Response.json({ success: "ok", data: org });
    } catch(error) {
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async findOrgByDomainAndCreateOrgToken(domain: string): Promise<OrganizationRow | null> {
    console.log("Por ir a buscar la organizacion");
    try {
      console.log("DOMAIN:", domain);
      if (!domain) return null;

      const rootDomain = normalizeOrgDomain(domain);
      console.log("ROOT DOMAIN:", rootDomain);
      const org = await this.service.findOrgByDomainAndCreateOrgToken(rootDomain)

      return org;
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

  async findUserOrganizationByDomain(
    domain: string,
    userId: number,
    tenantId: number,
  ): Promise<
    | {
      organization_id: number;
      root_domain: string;
      verified: number;
      granted_role: string;
    }
    | null
    | undefined
  > {
    try {
      const user = await this.service.findUserOrganizationByDomain(domain, userId, tenantId);
      return user;
    } catch (e) {
      console.error("[OrganizationController Error]:", e);
      return null;
    }
  }

  async validateOrg(req: Request, context: AuthContext | undefined): Promise<Response> {
    if (!context?.userId || !context?.tenantId) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    console.log("validateOrg controller");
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
          { status: 400 },
        );
      }
      console.log("normalizando el dominio");
      const domain = normalizeOrgDomain(body.domain);
      if (!domain) {
        return Response.json(
          {
            error: "Bad Request",
            message: "Dominio inválido",
          },
          { status: 400 },
        );
      }
      //metodo interno del controller
      const org = await this.findOrgByDomainOrCreate(domain);
      if (!org) {
        return Response.json(
          {
            error: "Bad Request",
            message: "No se pudo crear  o encontrar la organizacion",
          },
          { status: 400 },
        );
      }
      console.log("organizacion encontrada o creada id:", org);
      const method = body.method || "dns";
      console.log("metodo seleccionado para validacion de ornwership:", method);
      const isValidated = await this.service.validateOwnership({
        domain,
        tenantId: context.tenantId,
        userId: context.userId,
        method,
        demoBypass: false,
      });

      if (isValidated) {
        return Response.json(
          {
            message: "La Organización se validó exitosamente",
            domain,
          },
          { status: 200 },
        );
      }

      return Response.json(
        {
          error: "Verification Failed",
          message: `No se pudo verificar el reto ${method.toUpperCase()} para ${domain}.`,
        },
        { status: 400 },
      );
    } catch (error) {
      console.error("[OrganizationController.validateOrg] Error:", error);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async updateMember(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    const allowedRoles: GrantedRole[] = ["internal_owner", "external_auditor", "viewer", "banned"];

    try {
      if (!context) {
        return Response.json({ error: "No autenticado" }, { status: 401 });
      }

      const UpdateSchema = z.object({
        targetUserId: z.number().int().positive(),
        newRole: z
          .string()
          .refine((val): val is GrantedRole => allowedRoles.includes(val as GrantedRole), {
            message: `Must be one of the following: ${allowedRoles.join(", ")}`,
          }),
      });

      const parsed = UpdateSchema.safeParse(await req.json());
      console.log({ parsed });
      if (!parsed.success) {
        return Response.json(
          {
            error: "Bad Request",
            details: parsed.error.flatten(),
          },
          { status: 400 },
        );
      }

      const { targetUserId, newRole } = parsed.data;
      console.log(`[USER ID]:${targetUserId},[NEW ROLE:]${newRole}`);
      console.log(`[REQUIRED DATA TO UPDATE MEMBER:]`, { context, targetUserId, newRole });
      const updated = await this.service.updateMemberRole(
        context.tenantId,
        context.orgId,
        targetUserId,
        newRole,
      );

      if (updated) {
        console.log("[ UPDATED :]", updated);
        return Response.json({ body: updated }, { status: 200 });
      }
      return Response.json({ message: "Something went wrong" }, { status: 500 });
    } catch (error) {
      console.error("[OrganizationController.updateMember] Error:", error);
     if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async getAllMembers(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      const members = await this.service.getMembers(context.orgId, context.tenantId);
      return Response.json({ members }, { status: 200 });
    } catch (error) {
      console.error("[OrganizationController.getAllMembers] Error:", error);
     if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async addMember(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    // 1. Definición de roles permitidos para este endpoint
    const allowedRoles: GrantedRole[] = ["external_auditor", "viewer", "banned"];

    if (!context) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }

    try {
      // 2. Uso de allowedRoles dinámico en el Schema
      const AddSchema = z
        .object({
          orgId: z.number().int().positive(),
          email: z.string().email(),
          role: z
            .string()
            .refine((val): val is GrantedRole => allowedRoles.includes(val as GrantedRole), {
              message: `El rol debe ser uno de los siguientes: ${allowedRoles.join(", ")}`,
            }),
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
      console.log("EMAIL INVITADO:", invitedEmail);
      const targetUser = await this.userService.findUserByEmail(invitedEmail);
      if (!targetUser) {
        return Response.json(
          { error: "Usuario no encontrado", message: "No existe ningún usuario con ese email." },
          { status: 404 },
        );
      }
      if (targetUser.tenant_type !== undefined && targetUser.tenant_type !== "mssp_auditor") {
        return Response.json(
          {
            error: "Forbidden",
            message:
              "Solo se pueden agregar usuarios con cuenta de tipo MSSP Auditor a otras organizaciones.",
          },
          { status: 403 },
        );
      }
      console.log("PARAMETROS PARA AÑADIR EL USUARIO:", context, targetUser.id, parsed.data);
      const added = await this.service.addMember(
        context.tenantId,
        context.orgId,
        targetUser.id,
        parsed.data.role,
        context.userId,
      );
      console.log("USUARIO AÑADIDO", added);
      if (!added) {
        return Response.json(
          { error: "No se pudo agregar el miembro a la organización." },
          { status: 400 },
        );
      }

      return Response.json(
        { message: "Miembro agregado correctamente a la organización.", data: added },
        { status: 200 },
      );
    } catch (error) {
      console.error("[OrganizationController.addMember] Error:", error);
     if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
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
        role: z
          .string()
          .refine((val): val is GrantedRole => allowedRoles.includes(val as GrantedRole), {
            message: `Solo se permite invitar con los siguientes roles: ${allowedRoles.join(", ")}`,
          }),
      })
      .strict();

    try {
      const parsed = InviteSchema.safeParse(await req.json());
      console.log("DATA PARSEADA:", parsed.data);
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
      console.log("EMAIL INVITADO:", invitedEmail, "BY CONTEXT:", context);
      const created = await this.service.createInvitation(
        context.tenantId,
        context.orgId,
        invitedEmail,
        parsed.data.role,
        context.userId,
      );
      console.log("CREATED INVITATION:", created);
      if (!created) {
        return Response.json({ error: "No se pudo crear la invitación." }, { status: 500 });
      }

      try {
        const acceptUrl = `${process.env.FRONTEND_URL || `http://localhost:${process.env.PORT || 8080}`}/api/org/invite/accept?token=${created.token}`;
        await emailService.sendInvitationEmail(invitedEmail, created.token, acceptUrl);
      } catch (e) {
        console.error("[OrganizationController.inviteMember] Failed to send invite email", e);
      }

      return Response.json({ message: "Invitación enviada.", data: created }, { status: 201 });
    } catch (error) {
      console.error("[OrganizationController.inviteMember] Error:", error);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async acceptInvite(req: Request, context: AuthContext | undefined): Promise<Response> {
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
      console.log(`[ACCEPTED INVITATION:]${accepted}]`);
      if (!accepted) {
        return Response.json({ error: "Invalid or expired token" }, { status: 400 });
      }
      return Response.json({ message: "Invitación aceptada", data: accepted }, { status: 200 });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[OrganizationController.acceptInvite] Error:", message);
      return Response.json({ error: message }, { status: 400 });
      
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
    const parsed = (await req.json()) as { orgId: number; token: string; targetUserId: number };
    console.log("PARSED", parsed);

    try {
      await this.service.revokeInvitationByToken(parsed.token, parsed.targetUserId, context.orgId);
      return Response.json({ message: "Invitación revocada" }, { status: 200 });
    } catch (error) {
      console.error("[OrganizationController.revokeInvite] Error:", error);
     if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }
  async findOrCreateUnverifiedOrg(
    domain: string,
    tenantId: number,
    userId: number,
  ): Promise<number | null> {
    try {
      const res = await this.service.findOrCreateUnverifiedOrg(domain, tenantId, userId);
      return res;
    } catch (e) {
      console.log(e);
      return null;
    }
  }

  async rejectInvite(req: Request, context: AuthContext | undefined): Promise<Response> {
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
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[OrganizationController.rejectInvite] Error:", message);
      return Response.json({ error: message }, { status: 400 });
    }
  }
}
