import { jwtVerify } from "jose";
import { JWT_SECRET } from "../src/auth";
import type { TenantType, UserRole, UserStatus } from "../src/types";

function isValidPlanTier(value: unknown): value is "free" | "premium" {
  return value === "free" || value === "premium";
}

function isValidUserRole(value: unknown): value is UserRole {
  return value === "user" || value === "platform_admin" || value === "support";
}

function isValidUserStatus(value: unknown): value is UserStatus {
  return value === "active" || value === "unverfied" || value === "suspended";
}

function isUserStatusValidated(status: UserStatus): boolean {
  return status === "active";
}

/**
 * Resolves whether a verified session token is read-only.
 *
 * Guest (demo) tokens must carry `sessionKind: "guest"` and `readOnly: true`; any other
 * combination for a guest token is rejected so a malformed token can never widen access.
 * Regular sessions omit both claims.
 */
function resolveReadOnlyClaim(sessionKind: unknown, readOnly: unknown): boolean {
  if (sessionKind === undefined) {
    if (readOnly !== undefined && typeof readOnly !== "boolean") {
      throw new Error("Invalid readOnly claim");
    }
    return readOnly === true;
  }
  if (sessionKind !== "guest") throw new Error("Invalid sessionKind claim");
  if (readOnly !== true) throw new Error("Guest sessions must be read-only");
  return true;
}

export async function requireAuth(req: Request): Promise<{
  context?: {
    userId: number;
    tenantId: number;
    role: UserRole;
    tenant_type: TenantType;
    planTier: "free" | "premium";
    userStatus: UserStatus;
    readOnly: boolean;
  };
  errorResponse?: Response;
}> {
  const authHeader = req.headers.get("Authorization") || "";
  const tokenMatch = authHeader.match(/^Bearer\s+(.+)$/i);
  const token = tokenMatch && tokenMatch[1] ? tokenMatch[1].trim() : null;

  if (!token) {
    return {
      errorResponse: Response.json(
        { error: "No autorizado", message: "Falta token Bearer" },
        { status: 401 },
      ),
    };
  }

  try {
    const { payload } = await jwtVerify(token, JWT_SECRET);
    console.log("[PAYLOAD:]", payload);
    if (payload.purpose !== "session") {
      throw new Error("Invalid token purpose");
    }

    const tenant_type = payload.tenant_type as TenantType;
    const userId = payload.userId;
    const tenantId = payload.tenantId;
    const role = payload.role;
    const planTier = payload.planTier;
    const userStatus = payload.userStatus;

    if (typeof userId !== "number" || !Number.isInteger(userId) || userId <= 0) {
      console.log("[requireAuth: user id no es numero o es menor a 0]:", userId);
      throw new Error("Invalid userId claim");
    }
    if (typeof tenantId !== "number" || !Number.isInteger(tenantId) || tenantId <= 0) {
      console.log("[requireAuth: Tenant id no es numero o es menor a 0]:", tenantId);
      throw new Error("Invalid tenantId claim");
    }
    if (!isValidUserRole(role)) {
      console.log("[requireAuth: no es el role válido]:", isValidUserRole(role), role);
      throw new Error("Invalid role claim");
    }
    if (!isValidPlanTier(planTier)) {
      console.log("[requireAuth: no es valido plantier]:", planTier);
      throw new Error("Invalid planTier claim");
    }
    if (!isValidUserStatus(userStatus)) {
      console.log("[requireAuth: no es valido el userStatus]:", userStatus);
      throw new Error("Invalid userStatus claim");
    }
    const readOnly = resolveReadOnlyClaim(payload.sessionKind, payload.readOnly);
    if (!isUserStatusValidated(userStatus)) {
      return {
        errorResponse: Response.json(
          { error: "No autorizado", message: "Confirma tu email para continuar." },
          { status: 403 },
        ),
      };
    }

    return {
      context: {
        userId,
        tenantId,
        role,
        planTier,
        userStatus,
        tenant_type,
        readOnly,
      },
    };
  } catch (e) {
    console.error("[requireAuth: error en la verificación del token]:", e);
    return {
      errorResponse: Response.json(
        { error: "Sesión inválida", message: "Token expirado o alterado" },
        { status: 401 },
      ),
    };
  }
}

export async function isPremium(req: Request): Promise<Response | null> {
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
