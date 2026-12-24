import { isValidUrl } from "../../helpers/isValidUrl";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import type { AuthContext, GrantedRole, OrganizationRow, OrgAuthContext } from "../types";
import { z } from "zod";
import { CveInventoryResponseSchema, type CveInventoryQuery } from "./cveInventory.types";
import { InfrastructureMapQuerySchema } from "./infrastructureMap.types";
import {
  ActionableFindingsResponseSchema,
  type ActionableFindingsPageQuery,
} from "./actionableFindings.types";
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
    const querySchema = z
      .object({
        page: z.coerce.number().int().positive().default(1),
        pageSize: z.coerce.number().int().positive().max(100).default(20),
        search: z.string().trim().max(120).optional(),
        severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]).optional(),
        technology: z.string().trim().max(120).optional(),
      })
      .strict();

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
      severity: parsedQuery.data.severity ?? null,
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

  async getActionableFindings(
    req: Request,
    context: OrgAuthContext | undefined,
  ): Promise<Response> {
    if (!context) return createErrorResponse(Errors.Unauthenticated());

    const url = new URL(req.url);
    const pageSchema = z.coerce.number().int().positive().max(100_000).default(1);
    const pageSizeSchema = z.coerce.number().int().positive().max(10).default(10);
    const parsedQuery = z
      .object({
        portsPage: pageSchema,
        ipsPage: pageSchema,
        changesPage: pageSchema,
        pageSize: pageSizeSchema,
      })
      .strict()
      .safeParse({
        portsPage: url.searchParams.get("portsPage") ?? undefined,
        ipsPage: url.searchParams.get("ipsPage") ?? undefined,
        changesPage: url.searchParams.get("changesPage") ?? undefined,
        pageSize: url.searchParams.get("pageSize") ?? undefined,
      });

    if (!parsedQuery.success) {
      return Response.json(
        {
          success: false,
          error: "Invalid actionable findings query",
          details: parsedQuery.error.flatten(),
        },
        { status: 400 },
      );
    }

    const query: ActionableFindingsPageQuery = {
      organizationId: context.orgId,
      tenantId: context.tenantId,
      ...parsedQuery.data,
    };

    try {
      const findings = await this.service.getActionableFindings(query);
      const validatedFindings = ActionableFindingsResponseSchema.safeParse(findings);
      if (!validatedFindings.success) {
        console.error(
          "[OrganizationController.getActionableFindings] Invalid service response:",
          validatedFindings.error.issues,
        );
        return createErrorResponse(Errors.InternalError());
      }
      return Response.json(validatedFindings.data, { status: 200 });
    } catch (error: unknown) {
      console.error("[OrganizationController.getActionableFindings] Error:", error);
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
      const isValidated = await this.service.validateOwnership({
        domain,
        tenantId: context.tenantId,
        userId: context.userId,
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
        Errors.BadRequest(`No se pudo reclamar la organización ${domain}.`),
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

  async getInfrastructureMap(req: Request, context: OrgAuthContext | undefined): Promise<Response> {
    if (!context) return createErrorResponse(Errors.Unauthenticated());
    const url = new URL(req.url);
    const parsed = InfrastructureMapQuerySchema.safeParse({
      country: url.searchParams.get("country") ?? undefined,
      asn: url.searchParams.get("asn") ?? undefined,
      server: url.searchParams.get("server") ?? undefined,
      page: url.searchParams.get("page") ?? undefined,
      pageSize: url.searchParams.get("pageSize") ?? undefined,
    });
    if (!parsed.success) {
      return Response.json(
        { success: false, error: "Invalid infrastructure map query", details: parsed.error.flatten() },
        { status: 400 },
      );
    }
    try {
      const result = await this.service.getInfrastructureMap({
        ...parsed.data,
        organizationId: context.orgId,
        tenantId: context.tenantId,
      });
      return Response.json(result, { status: 200 });
    } catch (error: unknown) {
      console.error("[OrganizationController.getInfrastructureMap] Error:", error);
      return createErrorResponse(Errors.InternalError());
    }
  }

}
