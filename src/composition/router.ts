import { requireAuth } from "../../middlewares/permision";
import type { AuthContext } from "../types";
import type { AuthorizationCache } from "../auth/authorizationCache";
export const ALLOWED_ORIGIN = process.env.FRONTEND_URL || "http://localhost:3000";
console.log({ ALLOWED_ORIGIN });
export type ControllerHandler = (
  req: Request,
  context?: AuthContext,
) => Promise<Response> | Response;

export type RouteOptions = {
  /**
   * Marks an authenticated route as safe for read-only (guest/demo) sessions.
   * Routes are denied to read-only sessions unless they opt in, so a new mutating
   * route can never be reached by a guest by accident.
   */
  allowReadOnly?: boolean;
  /** Allows a viewer-only account to attempt the initial organization ownership claim. */
  allowViewer?: boolean;
};

type RouteDefinition = {
  handler: ControllerHandler;
  requiresAuth?: boolean;
  requiresPremium?: boolean;
  allowReadOnly?: boolean;
  allowViewer?: boolean;
};

const readOnlyDeniedBody = JSON.stringify({
  error: "READ_ONLY_SESSION",
  message: "This is a read-only demo session. Create an account to perform this action.",
});

export class Router {
  constructor(private readonly authorizationCache?: AuthorizationCache) {}

  // Mapa indexado por MÉTODO + PATH (ej: "POST:/api/scan")
  private routes = new Map<string, RouteDefinition>();

  post(
    path: string,
    handler: ControllerHandler,
    requiresAuth = false,
    requiresPremium = false,
    options: RouteOptions = {},
  ): void {
    this.routes.set(`POST:${path}`, {
      handler,
      requiresAuth,
      requiresPremium,
      allowReadOnly: options.allowReadOnly === true,
      allowViewer: options.allowViewer === true,
    });
  }

  get(
    path: string,
    handler: ControllerHandler,
    requiresAuth = false,
    requiresPremium = false,
    options: RouteOptions = {},
  ): void {
    this.routes.set(`GET:${path}`, {
      handler,
      requiresAuth,
      requiresPremium,
      allowReadOnly: options.allowReadOnly === true,
      allowViewer: options.allowViewer === true,
    });
  }

  options(path: string, handler: ControllerHandler): void {
    this.routes.set(`OPTIONS:${path}`, { handler });
  }

  // 🟢 ESTO UNE LOS ROUTERS: Copia las rutas de otro Router auxiliar en este
  use(subRouter: Router): void {
    for (const [key, route] of subRouter.getRoutes().entries()) {
      this.routes.set(key, route);
    }
  }

  // Getter auxiliar necesario para el método use()
  getRoutes(): Map<string, RouteDefinition> {
    return this.routes;
  }
  // El despachador que va a invocar Bun.serve
  async resolve(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const key = `${req.method}:${url.pathname}`;
    const route = this.routes.get(key);

    const headers = {
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      // Security headers
      "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "geolocation=(), microphone=()",
    };

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    if (!route) {
      return new Response("Not Found", { status: 404, headers });
    }

    try {
      let response: Response;
      if (route.requiresAuth || route.requiresPremium) {
        const auth = await requireAuth(req);
        if (auth.errorResponse) {
          return auth.errorResponse;
        }
        if (!auth.context) {
          return new Response(JSON.stringify({ error: "No autorizado" }), {
            status: 401,
            headers,
          });
        }
        if (auth.context.readOnly && !route.allowReadOnly) {
          return new Response(readOnlyDeniedBody, {
            status: 403,
            headers: { ...headers, "Content-Type": "application/json" },
          });
        }
        if (this.authorizationCache) {
          const authorization = await this.authorizationCache.get(
            auth.context.userId,
            auth.context.tenantId,
          );

          if (!authorization || authorization.userStatus !== "active") {
            return new Response(
              JSON.stringify({
                error: "No autorizado",
                message: "La cuenta no está activa.",
              }),
              { status: 401, headers },
            );
          }

          auth.context.userStatus = authorization.userStatus;
          const hasApplicationAccess = authorization.memberships.some(
            (membership) =>
              membership.grantedRole === "internal_owner" ||
              membership.grantedRole === "external_auditor" ||
              membership.grantedRole === "viewer",
          );

          const hasViewerMembership = authorization.memberships.some(
            (membership) => membership.grantedRole === "viewer",
          );

          const canUseViewerBootstrapRoute =
            route.allowViewer &&
            auth.context.tenant_type === "company_internal" &&
            (hasViewerMembership || authorization.memberships.length === 0);

          if (!auth.context.readOnly && !hasApplicationAccess && !canUseViewerBootstrapRoute) {
            return new Response(
              JSON.stringify({
                error: "No autorizado",
                message: "El usuario no tiene permisos de acceso.",
              }),
              { status: 401, headers },
            );
          }
        }
        if (route.requiresPremium && auth.context.planTier !== "premium") {
          return new Response(
            JSON.stringify({
              error: "Forbidden",
              message: "Los históricos pertenecen al plan Premium.",
            }),
            {
              status: 403,
              headers,
            },
          );
        }
        response = await route.handler(req, auth.context);
      } else {
        response = await route.handler(req);
      }

      if (!response.headers.get("Content-Type")?.includes("text/event-stream")) {
        Object.entries(headers).forEach(([k, v]): void => response.headers.set(k, v));
      }
      return response;
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`[Router Error]:`, message);
      return new Response("Internal Server Error", { status: 500, headers });
    }
  }
}

/** Route option for authenticated routes that only read data and are safe for guest sessions. */
export const READ_ONLY_SAFE: RouteOptions = Object.freeze({ allowReadOnly: true });
