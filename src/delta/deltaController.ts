import { requireAuth } from "../../middlewares/permision";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { validateDeltaPayload } from "./deltaContract";
import { type DeltaEngineService } from "./deltaService";

export class DeltaController {
  constructor(private deltaService: DeltaEngineService) {}
  getCustomDelta = async (req: Request): Promise<Response> => {
    try {
      const body: unknown = await req.json();

      const validationError = validateDeltaPayload(body);
      if (!validationError) {
        return new Response("Bad Request", { status: 400 });
      }

      const deltaResults = await this.deltaService.getFilteredChanges(
        body.currentScanId,
        body?.previousScanId,
        body?.filters,
      );

      return new Response(
        JSON.stringify({
          success: true,
          data: deltaResults,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch (e) {
      console.error("DELTA_CONTROLLER_ERROR", String(e));
      return new Response(JSON.stringify({ error: "Internal Server Error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };

  getHistoricDelta = async (req: Request): Promise<Response> => {
    try {
      // 🟢 Extraemos los parámetros de la URL de Bun/Fetch nativo
      const context = await requireAuth(req);

      // Validamos que exista el parámetro
      const tenantId = Number(context.context?.tenantId);
      const url = new URL(req.url);
      const domain = url.searchParams.get("domain")?.trim();

      if (isNaN(tenantId)) {
        return new Response(JSON.stringify({ error: "tenantId debe ser un número válido" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (!domain) {
        return new Response(
          JSON.stringify({ error: "domain es obligatorio en la query string" }),
          { status: 400, headers: { "Content-Type": "application/json" } },
        );
      }

      const normalizedDomain = normalizeOrgDomain(domain);
      if (!normalizedDomain) {
        return new Response(JSON.stringify({ error: "domain no es válido" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const historic = await this.deltaService.getLastsChanges(tenantId, normalizedDomain);

      return new Response(JSON.stringify({ success: true, data: historic }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    } catch (e: any) {
      console.error("[HISTORIC_DELTA_ERROR]:", e);
      // 🟢 Tip: e.message asegura que el error no viaje como un objeto vacío '{}'
      return new Response(JSON.stringify({ error: e.message || "Internal Error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };
}
