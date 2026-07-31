import { requireAuth } from "../../middlewares/permision";
import type { AuthContext } from "../types";

export type ControllerHandler = (
  req: Request,
  context?: AuthContext,
) => Promise<Response> | Response;

type RouteDefinition = {
  handler: ControllerHandler;
  requiresAuth?: boolean;
  requiresPremium?: boolean;
};

export class Router {
  // Mapa indexado por MÉTODO + PATH (ej: "POST:/api/scan")
  private routes = new Map<string, RouteDefinition>();

  post(
    path: string,
    handler: ControllerHandler,
    requiresAuth = false,
    requiresPremium = false,
  ): void {
    this.routes.set(`POST:${path}`, { handler, requiresAuth, requiresPremium });
  }

  get(
    path: string,
    handler: ControllerHandler,
    requiresAuth = false,
    requiresPremium = false,
  ): void {
    this.routes.set(`GET:${path}`, { handler, requiresAuth, requiresPremium });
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
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    };

    if (req.method === "OPTIONS") {
      return new Response(null, { headers });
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
    } catch (error: any) {
      console.error(`[Router Error]:`, error.message);
      return new Response("Internal Server Error", { status: 500, headers });
    }
  }
}
