import { isValidUrl } from "../../helpers/isValidUrl";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import type { AuthContext, GrantedRole, OrganizationRow, OrgAuthContext } from "../types";
import { z } from "zod";
import { CveInventoryResponseSchema, type CveInventoryQuery, type CveSeverity } from "./cveInventory.types";
import { type OrganizationService } from "./service";
import type { UserService } from "../users/service";
import { AppError, createErrorResponse, ERROR, Errors } from "../../helpers/errorHelper";

export class OrganizationController {
  constructor(
    private service: OrganizationService,
    private userService: UserService,
  ) {}

  async getCveInventory(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) return createErrorResponse(Errors.Unauthenticated());

    const url = new URL(req.url);
    const querySchema = z.object({
      page: z.coerce.number().int().positive().default(1),
      pageSize: z.coerce.number().int().positive().max(100).default(20),
      search: z.string().trim().max(120).optional(),
      severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]).optional(),
      technology: z.string().trim().max(120).optional(),
    }).strict();

    const parsedQuery = querySchema.safeParse({
      page: url.searchParams.get("page") ?? undefined,
      pageSize: url.searchParams.get("pageSize") ?? undefined,
      search: url.searchParams.get("search") ?? undefined,
      severity: url.searchParams.get("severity") ?? undefined,
      technology: url.searchParams.get("technology") ?? undefined,
    });

    if (!parsedQuery.success) {
      return Response.json(
        { success: false, error: "Invalid inventory query", details: parsedQuery.error.flatten() },
        { status: 400 },
      );
    }

    const inventoryQuery: CveInventoryQuery = {
      organizationId: context.orgId,
      tenantId: context.tenantId,
      page: parsedQuery.data.page,
      pageSize: parsedQuery.data.pageSize,
      search: parsedQuery.data.search || null,
      severity: (parsedQuery.data.severity as CveSeverity | undefined) ?? null,
      technology: parsedQuery.data.technology || null,
    };

    try {
      const inventory = await this.service.getCveInventory(inventoryQuery);
      const validatedInventory = CveInventoryResponseSchema.safeParse(inventory);
      if (!validatedInventory.success) {
        console.error(
          "[OrganizationController.getCveInventory] Invalid service response:",
          validatedInventory.error.issues,
        );
        return createErrorResponse(Errors.InternalError());
      }
      return Response.json(validatedInventory.data, { status: 200 });
    } catch (error: unknown) {
      console.error("[OrganizationController.getCveInventory] Error:", error);
      return createErrorResponse(Errors.InternalError());
    }
  }

  async findOrg(req: Request): Promise<Response> {
    try {
      const body = (await req.json()) as { domain: string };
      const domain = body.domain;
      console.log("[FIND ORG:]", domain);
      const org = await this.findOrgByDomainOrCreate(domain);
      console.log(org);
      if (!org) {
        return createErrorResponse(Errors.NotFound());
      }
      return Response.json({ success: "ok", data: org });
    } catch (error) {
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
      const org = await this.service.findOrgByDomainAndCreateOrgToken(rootDomain);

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
      return createErrorResponse(Errors.UnauthorizedRole());
    }

    console.log("validateOrg controller");
    try {
      const body = (await req.json()) as {
        domain?: string;
        method?: "dns" | "http";
        demoBypass?: boolean;
      };

      if (!body.domain) {
        return createErrorResponse(Errors.BadRequest("domain field is required"));
      }
      console.log("normalizando el dominio");
      const domain = normalizeOrgDomain(body.domain);
      if (!domain) {
        return createErrorResponse(Errors.BadRequest("invalid domain"));
      }
      //metodo interno del controller
      const org = await this.findOrgByDomainOrCreate(domain);
      if (!org) {
        return createErrorResponse(Errors.BadRequest("cannot create or found the organization"));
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
            message: "The organization was validated",
            domain,
          },
          { status: 200 },
        );
      }
      return createErrorResponse(
        Errors.BadRequest(`No se pudo verificar el reto ${method.toUpperCase()} para ${domain}.`),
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
        return createErrorResponse(Errors.UnauthorizedRole());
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
            error: ERROR.BAD_REQUEST,
            message: parsed.error.flatten(),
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
      return createErrorResponse(Errors.InternalError());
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
      return createErrorResponse(Errors.Unauthenticated());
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
      return createErrorResponse(Errors.Unauthenticated());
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
              message: `Role must be one of the following: ${allowedRoles.join(", ")}`,
            }),
        })
        .strict();

      const parsed = AddSchema.safeParse(await req.json());
      if (!parsed.success) {
        return Response.json(
          { error: ERROR.BAD_REQUEST, message: parsed.error.flatten() },
          { status: 400 },
        );
      }

      if (parsed.data.orgId !== context.orgId) {
        return createErrorResponse(Errors.UnauthorizedRole());
      }

      const invitedEmail = parsed.data.email.trim().toLowerCase();
      console.log("EMAIL INVITADO:", invitedEmail);

      console.log("PARAMETROS PARA AÑADIR EL USUARIO:", context, invitedEmail, parsed.data);
      const added = await this.service.addMember(
        context.tenantId,
        context.orgId,
        parsed.data.role,
        context.userId,
        invitedEmail,
      );
      console.log("USUARIO AÑADIDO", added);
      if (!added) {
        return createErrorResponse(Errors.BadRequest("user cannot be added to organization"));
      }

      return Response.json(
        { message: "member was successfully added to organization.", data: added },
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
      return createErrorResponse(Errors.Unauthenticated());
    }

    const InviteSchema = z
      .object({
        orgId: z.number().int().positive(),
        email: z.string().email(),
        role: z
          .string()
          .refine((val): val is GrantedRole => allowedRoles.includes(val as GrantedRole), {
            message: `you can only invites next roles: ${allowedRoles.join(", ")}`,
          }),
      })
      .strict();

    try {
      const parsed = InviteSchema.safeParse(await req.json());
      console.log("DATA PARSEADA:", parsed.data);
      if (!parsed.success) {
        return Response.json(
          { error: "Bad Request", message: parsed.error.flatten() },
          { status: 400 },
        );
      }

      if (parsed.data.orgId !== context.orgId) {
        return createErrorResponse(Errors.BadRequest("you cannot perform that action"));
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
        return createErrorResponse(Errors.InternalError("invitation cannot be created"));
      }
      return Response.json({ message: "invitation sent", data: created }, { status: 201 });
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
      return createErrorResponse(Errors.Unauthenticated());
    }
    try {
      const AcceptSchema = z.object({ token: z.string().min(10).optional() }).strict();
      const parsed = AcceptSchema.safeParse(await req.json().catch((): object => ({})));
      const tokenFromQuery: string | null = new URL(req.url).searchParams.get("token");
      const token = parsed.success && parsed.data.token ? parsed.data.token : tokenFromQuery;
      if (!token || typeof token !== "string") {
        return Response.json({ error: "token is required" }, { status: 400 });
      }

      const user = await this.userService.getUserById(context.userId);
      if (!user) {
        return createErrorResponse(Errors.NotFound());
      }

      const accepted = await this.service.acceptInvitation(token, context.userId, user.email);
      console.log(`[ACCEPTED INVITATION:]${accepted}]`);
      if (!accepted) {
        return createErrorResponse(Errors.InvalidCredentials());
      }
      return Response.json({ message: "invitation accepted", data: accepted }, { status: 200 });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[OrganizationController.acceptInvite] Error:", message);
      return createErrorResponse(Errors.BadRequest(message));
    }
  }

  async listInvites(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) return createErrorResponse(Errors.Unauthenticated());
    if (context.orgRole !== "internal_owner") {
      return createErrorResponse(Errors.UnauthorizedRole());
    }
    try {
      const invites = await this.service.listPendingInvitations(context.tenantId, context.orgId);
      return Response.json({ invites }, { status: 200 });
    } catch (e) {
      console.error("[OrganizationController.listInvites] Error:", e);
      return createErrorResponse(Errors.InternalError());
    }
  }

  async revokeInvite(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) return createErrorResponse(Errors.Unauthenticated());
    if (context.orgRole !== "internal_owner") {
      return createErrorResponse(Errors.UnauthorizedRole());
    }
    const parsed = (await req.json()) as { orgId: number; token: string; targetUserId: number };
    console.log("PARSED", parsed);

    try {
      await this.service.revokeInvitationByToken(parsed.token, parsed.targetUserId, context.orgId);
      return Response.json({ message: "invitation revoked" }, { status: 200 });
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
    if (!context) return createErrorResponse(Errors.Unauthenticated());

    const RejectSchema = z.object({ token: z.string().min(5) }).strict();
    const parsed = RejectSchema.safeParse(await req.json());
    if (!parsed.success) {
      return Response.json(
        { error: ERROR.BAD_REQUEST, message: parsed.error.flatten() },
        { status: 400 },
      );
    }

    try {
      const user = await this.userService.getUserById(context.userId);
      if (!user) return Response.json({ error: "user not found" }, { status: 404 });
      await this.service.rejectInvitation(parsed.data.token, user.email);
      return Response.json({ message: "invitation rejected" }, { status: 200 });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[OrganizationController.rejectInvite] Error:", message);
      return createErrorResponse(Errors.BadRequest(message));
    }
  }
}
