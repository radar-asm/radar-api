
import z from 'zod';
import type { AuthContext, GrantedRole, RequireOrgRoleResult, TenantType } from "../src/types";

const BodySchema = z.object({
  orgId: z.union([z.string(), z.number()]).optional(),
});

type OrgRepository = {
  getMemberRole(userId: number, orgId: number): Promise<{ grantedRole: GrantedRole; orgDomain: string; organizationId: number } | null>;
};

export function requireTenantType(allowedTypes: TenantType[]) {
  return (req: Request, context: AuthContext | undefined) => {
    if (!context || !context.userId) {
      return {
        errorResponse: Response.json(
          { error: "No autenticado", message: "Contexto de usuario inexistente" },
          { status: 401 }
        ),
      };
    }

    if (!allowedTypes.includes(context.tenant_type)) {
      return {
        errorResponse: Response.json(
          { error: "No tenés permisos globales para realizar esta acción." },
          { status: 403 }
        ),
      };
    }

    return { newContext: context };
  };
}


export const requireCompanyInternal = requireTenantType(["company_internal"]);
export function requireOrgRole(
  allowedRoles: GrantedRole[],
  orgRepo?: OrgRepository,
): (req: Request, context: AuthContext | undefined) => Promise<RequireOrgRoleResult> {
  return async (
    req: Request,
    context: AuthContext | undefined,
  ): Promise<RequireOrgRoleResult> => {

    // 1. Validar autenticación previa
    if (!context || !context.userId) {
      return {
        errorResponse: Response.json(
          {
            error: "No autenticado",
            message: "Contexto de usuario inexistente"
          },
          { status: 401 }
        ),
      };
    }

    let rawOrgId: unknown;

    try {
      const url = new URL(req.url);
const param = url.searchParams.get("orgId");
rawOrgId = param !== null && param !== "" ? Number(param) : undefined;
console.log({rawOrgId})
      const rawJson = await req.clone().json().catch(() => ({}));

      // Zod parsea el 'unknown' de forma segura
      const result = BodySchema.safeParse(rawJson);

      if (result.success && result.data.orgId && rawOrgId===undefined) {
        rawOrgId = result.data.orgId; // TypeScript ya sabe que es string
      }
    } catch {
      rawOrgId = rawOrgId ?? undefined;
    }

    const numericOrgId = typeof rawOrgId === "string" ? Number(rawOrgId) : Number(rawOrgId);

    console.log({numericOrgId})
    if (rawOrgId == null || Number.isNaN(numericOrgId) || numericOrgId <= 0) {
      return {
        errorResponse: Response.json(
          { error: "Se requiere un 'orgId' numérico válido en la petición." },
          { status: 400 },
        ),
      };
    }

    // 3. Consultar DB
    const repository = orgRepo ?? (await import("../src/composition/container")).orgRepository;
    const membership = await repository.getMemberRole(context.userId, numericOrgId);

    // 4. Validar pertenencia y bloqueos
    if (!membership || membership.grantedRole === "banned") {
      return {
        errorResponse: Response.json(
          { error: "No tenés acceso a esta organización." },
          { status: 403 }
        ),
      };
    }

    // 5. Validar roles permitidos
    if (!allowedRoles.includes(membership.grantedRole)) {
      return {
        errorResponse: Response.json(
          { error: "No poseés los privilegios necesarios en esta organización." },
          { status: 403 }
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
