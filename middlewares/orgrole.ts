import z from "zod";
import type { AuthContext, GrantedRole, RequireOrgRoleResult, TenantType } from "../src/types";

const BodySchema = z.object({
  orgId: z.union([z.string(), z.number()]).optional(),
});

type OrgRepository = {
  getMemberRole(
    userId: number,
    orgId: number,
    tenantId: number,
  ): Promise<{ grantedRole: GrantedRole; orgDomain: string; organizationId: number } | null>;
};

export function requireTenantType(
  allowedTypes: TenantType[],
): (
  req: Request,
  context: AuthContext | undefined,
) => { errorResponse?: Response; newContext?: AuthContext } {
  return (req: Request, context: AuthContext | undefined) => {
    if (!context || !context.userId) {
      return {
        errorResponse: Response.json(
          { error: "No autenticado", message: "Contexto de usuario inexistente" },
          { status: 401 },
        ),
      };
    }

    if (!allowedTypes.includes(context.tenant_type)) {
      return {
        errorResponse: Response.json(
          { error: "No tenés permisos globales para realizar esta acción." },
          { status: 403 },
        ),
      };
    }

    return { newContext: context };
  };
}

export const requireCompanyInternal = requireTenantType(["company_internal"]);

/**
 * Construye una política de autorización para una organización concreta.
 *
 * @description
 * - QUÉ: Define qué roles pueden operar sobre la organización solicitada.
 * - CÓMO: Resuelve `orgId` con precedencia header, body y query; valida la membresía y rechaza bloqueos o roles insuficientes.
 * - PARA QUÉ: Garantiza aislamiento entre organizaciones y evita escalar privilegios mediante parámetros manipulados.
 */
export function requireOrgRole(
  allowedRoles: GrantedRole[],
  orgRepo?: OrgRepository,
): (req: Request, context: AuthContext | undefined) => Promise<RequireOrgRoleResult> {
  return async (req: Request, context: AuthContext | undefined): Promise<RequireOrgRoleResult> => {
    // 1. Validar autenticación previa
    if (!context || !context.userId) {
      return {
        errorResponse: Response.json(
          {
            error: "No autenticado",
            message: "Contexto de usuario inexistente",
          },
          { status: 401 },
        ),
      };
    }

    let rawOrgId: unknown;

    try {
      const url = new URL(req.url);
      const headerOrgId = req.headers.get("x-org-id");
      rawOrgId = headerOrgId !== null && headerOrgId !== "" ? headerOrgId : undefined;
      const rawJson = await req
        .clone()
        .json()
        .catch(() => ({}));

      // Zod parsea el 'unknown' de forma segura
      const result = BodySchema.safeParse(rawJson);

      if (result.success && result.data.orgId !== undefined && rawOrgId === undefined) {
        rawOrgId = result.data.orgId;
      }

      const param = url.searchParams.get("orgId");
      if (rawOrgId === undefined && param !== null && param !== "") {
        rawOrgId = param;
      }
    } catch {
      rawOrgId = rawOrgId ?? undefined;
    }

    const numericOrgId = typeof rawOrgId === "string" ? Number(rawOrgId) : Number(rawOrgId);

    if (rawOrgId == null || Number.isNaN(numericOrgId) || numericOrgId <= 0) {
      return {
        errorResponse: Response.json(
          { error: "Se requiere un 'orgId' numérico válido en la petición." },
          { status: 400 },
        ),
      };
    }

    console.log("[CHECKING CONTEXT USER ID AND USER ID:]", context, numericOrgId, rawOrgId);
    // 3. Consultar DB
    const membership = orgRepo
      ? await orgRepo.getMemberRole(context.userId, numericOrgId, context.tenantId)
      : await (
          await import("../src/composition/container")
        ).authorizationCache.getMembership(context.userId, context.tenantId, numericOrgId);

    console.log("[ORG PERMISSION VALIDATION:]", membership, allowedRoles);

    // 4. Validar pertenencia y bloqueos
    if (!membership || membership.grantedRole === "banned") {
      return {
        errorResponse: Response.json(
          { error: "No tenés acceso a esta organización." },
          { status: 403 },
        ),
      };
    }

    // 5. Validar roles permitidos
    if (!allowedRoles.includes(membership.grantedRole)) {
      return {
        errorResponse: Response.json(
          { error: "No poseés los privilegios necesarios en esta organización." },
          { status: 403 },
        ),
      };
    }

    // 6. Retorno exitoso inmutable
    return {
      newContext: {
        ...context,
        orgId: numericOrgId,
        orgRole: membership.grantedRole,
        orgDomain: membership.orgDomain,
      },
    };
  };
}

export const isInternalOwner = requireOrgRole(["internal_owner"]);
