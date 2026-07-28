import { jwtVerify } from "jose";
import { JWT_SECRET } from "../src/auth";
import type { UserRole } from "../src/types";

function isValidPlanTier(value: unknown): value is "free" | "premium" {
  return value === "free" || value === "premium";
}

function isValidUserRole(value: unknown): value is UserRole {
  return value === "user" || value === "platform_admin" || value === "support";
}

export async function requireAuth(req: Request): Promise<{
  context?: {
    userId: number;
    tenantId: number;
    role: UserRole;
    planTier: "free" | "premium";
  };
  errorResponse?: Response;
}> {
  const cookieHeader = req.headers.get("Cookie") || "";
  const match = cookieHeader.match(/auth_token=([^;]+)/);
  const token = match ? match[1] : null;

  if (!token) {
    return {
      errorResponse: Response.json(
        { error: "No autorizado", message: "Falta token de sesión" },
        { status: 401 },
      ),
    };
  }

  try {
    const { payload } = await jwtVerify(token, JWT_SECRET);

    const userId = payload.userId;
    const tenantId = payload.tenantId;
    const role = payload.role;
    const planTier = payload.planTier;

    if (typeof userId !== "number" || !Number.isInteger(userId) || userId <= 0) {
      throw new Error("Invalid userId claim");
    }
    if (typeof tenantId !== "number" || !Number.isInteger(tenantId) || tenantId <= 0) {
      throw new Error("Invalid tenantId claim");
    }
    if (!isValidUserRole(role)) {
      throw new Error("Invalid role claim");
    }
    if (!isValidPlanTier(planTier)) {
      throw new Error("Invalid planTier claim");
    }

    return {
      context: {
        userId,
        tenantId,
        role,
        planTier,
      },
    };
  } catch (e) {
    return {
      errorResponse: Response.json(
        { error: "Sesión inválida", message: "Token expirado o alterado" },
        { status: 401 },
      ),
    };
  }
}

export async function isPremium(req: Request) {
  const auth = await requireAuth(req);
  if (auth.errorResponse) return auth.errorResponse;
  if (auth.context && auth.context.planTier === "free") {
    return Response.json(
      {
        error: "Forbidden",
        message: "Los históricos pertenecen al plan Premium.",
      },
      { status: 403 },
    );
  }
  return null;
}
