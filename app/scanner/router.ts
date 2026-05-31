
export type ControllerHandler = (req: Request) => Promise<Response> | Response;

export class Router {
  // Mapa indexado por MÉTODO + PATH (ej: "POST:/api/scan")
  private routes = new Map<string, ControllerHandler>();

  post(path: string, handler: ControllerHandler) {
    this.routes.set(`POST:${path}`, handler);
  }

  get(path: string, handler: ControllerHandler) {
    this.routes.set(`GET:${path}`, handler);
  }

  options(path: string, handler: ControllerHandler) {
    this.routes.set(`OPTIONS:${path}`, handler);
  }

  // El despachador que va a invocar Bun.serve
  async resolve(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const key = `${req.method}:${url.pathname}`;
    const handler = this.routes.get(key);

    // Manejo global de CORS para simplificar controladores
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
      // Inyectamos las cabeceras CORS automáticas si no es un evento streaming (SSE)
      if (!response.headers.get("Content-Type")?.includes("text/event-stream")) {
        Object.entries(headers).forEach(([k, v]) => response.headers.set(k, v));
      }
      return response;
    } catch (error: any) {
      console.error(`[Router Error]:`, error.message);
      return new Response("Internal Server Error", { status: 500, headers });
    }
  }
}
