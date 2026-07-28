
import { orgRepository } from "../src/composition/container";
import type { AuthContext, GrantedRole, RequireOrgRoleResult } from "../src/types";

export function requireOrgRole(allowedRoles: GrantedRole[]): (req: Request, context:  AuthContext | undefined) 
=> Promise<RequireOrgRoleResult> {
  return async (
    req: Request,
    context: AuthContext | undefined
  ): Promise<RequireOrgRoleResult> => {
    
    // 1. Validar autenticación previa
    if (!context || !context.userId) {
      return {
        errorResponse: Response.json(
          { error: "No autenticado", message: "Contexto de usuario inexistente" },
          { status: 401 }
        ),
      };
    }

    // 2. Extraer orgId sin consumir el Stream del Body principal
    // (Ejemplo clonando el stream si viene en el JSON, o leyendo de params/headers)
    let rawOrgId: unknown;
    
    try {
      // Usamos req.clone() para NO agotar el stream de la request original que usará el controller
      const body  = await req.clone().json() as { orgId?: number };
      rawOrgId = body?.orgId;
    } catch {
      rawOrgId = undefined;
    }

    const numericOrgId = Number(rawOrgId);

    if (!rawOrgId || isNaN(numericOrgId)) {
      return {
        errorResponse: Response.json(
          { error: "Se requiere un 'orgId' numérico válido en el body de la petición." },
          { status: 400 }
        ),
      };
    }

    // 3. Consultar DB
    const membership = await orgRepository.getMemberRole(context.userId, numericOrgId);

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