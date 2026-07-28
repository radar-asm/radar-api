
import { orgRepository } from "../src/composition/container";
import type { GrantedRole } from "../src/types";



// middlewares/orgAuth.ts
export async function requireOrgRole(allowedRoles: GrantedRole[]) {
  return async (req: Request, context: any) => {
    // 1. Necesitamos que el usuario ya esté autenticado (userId)
    const userId = context?.userId;
    if (!userId) {
      return Response.json({ error: "No autenticado" }, { status: 401 });
    }
    const orgId = context?.params?.orgId || context?.body?.orgId;

    if (!orgId || isNaN(Number(orgId))) {
      return Response.json(
        { error: "Se requiere un 'organizationId' válido para esta operación." },
        { status: 400 }
      );
    }

    const numericOrgId = Number(orgId);

    // 3. Consultar a la DB el rol real y fresco en esa Organización
    const member = await orgRepository.getMemberRole(userId, numericOrgId);

    // 4. Si no pertenece a la org o está baneado -> 403
    if (!member || member === "banned") {
      return Response.json(
        { error: "No tenés acceso a esta organización." },
        { status: 403 }
      );
    }

    // 5. Validar si su rol en ESA org cumple con los roles permitidos
    if (!allowedRoles.includes(member)) {
      return Response.json(
        { error: "No poseés los privilegios necesarios en esta organización." },
        { status: 403 }
      );
    }

    // 6. 🎯 LA MAGIA: Inyectamos el rol validado en el contexto
    context.orgId = numericOrgId
    context.orgRole = member // ej: 'internal_owner', 'viewer'

    return null; // Todo ok, pasa al controller
  };
}
