export type ControllerHandler = (req: Request) => Promise<Response> | Response;

export class Router {
  // Mapa indexado por MÉTODO + PATH (ej: "POST:/api/scan")
  private routes = new Map<string, ControllerHandler>();

  post(path: string, handler: ControllerHandler): void {
    this.routes.set(`POST:${path}`, handler);
  }

  get(path: string, handler: ControllerHandler): void {
    this.routes.set(`GET:${path}`, handler);
  }

  options(path: string, handler: ControllerHandler): void {
    this.routes.set(`OPTIONS:${path}`, handler);
  }

  // 🟢 ESTO UNE LOS ROUTERS: Copia las rutas de otro Router auxiliar en este
  use(subRouter: Router): void {
    for (const [key, handler] of subRouter.getRoutes().entries()) {
      this.routes.set(key, handler);
    }
  }

  // Getter auxiliar necesario para el método use()
  getRoutes(): Map<string, ControllerHandler> {
    return this.routes;
  }

  // El despachador que va a invocar Bun.serve
  async resolve(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const key = `${req.method}:${url.pathname}`;
    const handler = this.routes.get(key);

    const headers = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    };

    if (req.method === "OPTIONS") {
      return new Response(null, { headers });
    }

    if (!handler) {
      return new Response("Not Found", { status: 404, headers });
    }

    try {
      const response = await handler(req);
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
