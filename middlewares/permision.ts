import { jwtVerify } from "jose"; // O la lógica nativa que uses para verificar tu JWT
import type { GrantedRole } from "../src/types";

const JWT_SECRET = new TextEncoder().encode(process.env.JWT_SECRET || "super-secret-key-radar-12345");

export async function requireAuth(req: Request): Promise<{
  context?:
  {
    userId: number,
    tenantId: number,
    role: GrantedRole,
    planTier: "free" | "premium",
  }; errorResponse?: Response
}> {
  const cookieHeader = req.headers.get("Cookie") || "";
  const match = cookieHeader.match(/auth_token=([^;]+)/);
  const token = match ? match[1] : null;

  if (!token) {
    return {
      errorResponse: Response.json({ error: "No autorizado", message: "Falta token de sesión" }, { status: 401 })
    };
  }

  try {
    const { payload } = await jwtVerify(token, JWT_SECRET);
    console.log(payload.planTier)
    return {
      context: {
        userId: payload.userId as number,
        tenantId: payload.tenantId as number,
        role: payload.role as GrantedRole,
        planTier: payload.planTier as "free" | "premium",
      }
    };
  } catch (e) {
    return {
      errorResponse: Response.json({ error: "Sesión inválida", message: "Token expirado o alterado" }, { status: 401 })
    };
  }
}


export async function isPremium(req: Request) {

  const auth = await requireAuth(req);
  if (auth.errorResponse) return auth.errorResponse;
  console.log({ context: auth.context })
  if (auth && auth.context && auth.context.planTier === "free") {

    return Response.json({
      error: "Forbidden",
      message: "Los históricos pertenecen al plan Premium."
    }, { status: 403 });
  }
  return null
}
