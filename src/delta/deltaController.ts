import { ERROR } from "../../helpers/errorHelper";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import type { AuthContext } from "../types";
import { validateDeltaPayload } from "./deltaContract";
import { parseDeltaHistoryWindow } from "./deltaHistoryPeriod";
import { type DeltaEngineService } from "./deltaService";

export class DeltaController {
  constructor(private deltaService: DeltaEngineService) {}
  getCustomDelta = async (req: Request, context?: AuthContext): Promise<Response> => {
    try {
      if (!context?.tenantId || !context.userId) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const body: unknown = await req.json();

      const validationError = validateDeltaPayload(body);
      if (!validationError) {
        return new Response(ERROR.BAD_REQUEST, { status: 400 });
      }
      const currentScanId = Number(body.currentScanId);
      if (!Number.isSafeInteger(currentScanId) || currentScanId <= 0) {
        return new Response(ERROR.BAD_REQUEST, { status: 400 });
      }

      const deltaResults = await this.deltaService.getFilteredChanges(
        currentScanId,
        body?.previousScanId,
        body?.filters,
        context.tenantId,
        context.userId,
      );
      if (deltaResults === null) {
        return new Response(JSON.stringify({ error: "Scan not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }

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
        headers: {
          "Content-Type": "application/json",
        },
      });
    }
  };

  getHistoricDelta = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const tenantId = context.tenantId;
      const url = new URL(req.url);
      const domain = url.searchParams.get("domain")?.trim();

      if (isNaN(tenantId)) {
        return new Response(JSON.stringify({ error: "tenantId must be a valid number" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (!domain) {
        return new Response(JSON.stringify({ error: "domain is required in the query string" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const normalizedDomain = normalizeOrgDomain(domain);
      if (!normalizedDomain) {
        return new Response(JSON.stringify({ error: "domain is invalid" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const windowResult = parseDeltaHistoryWindow({
        period: url.searchParams.get("period"),
        month: url.searchParams.get("month"),
        year: url.searchParams.get("year"),
      });
      if (!windowResult.ok) {
        return new Response(JSON.stringify({ error: windowResult.error }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const historic = await this.deltaService.getLastsChanges(
        tenantId,
        context.userId,
        normalizedDomain,
        windowResult.value,
      );

      return new Response(
        JSON.stringify({
          success: true,
          data: historic,
          meta: {
            period: windowResult.value.period,
            ...(windowResult.value.period === "last_scan"
              ? { scanId: historic[0]?.id ?? null }
              : windowResult.value.from && windowResult.value.to
                ? {
                    from: windowResult.value.from.toISOString(),
                    to: windowResult.value.to.toISOString(),
                  }
                : {}),
          },
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    } catch (e: unknown) {
      const message = e instanceof Error ? e.message : String(e);

      console.error("[HISTORIC_DELTA_ERROR]:", message);
      // 🟢 Tip: e.message ensures the error does not travel as an empty object '{}'
      return new Response(JSON.stringify({ error: message || ERROR.INTERNAL_SERVER_ERROR }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };

  getInfrastructureSummary = async (req: Request, context: AuthContext): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const rawOrganizationId = url.searchParams.get("organizationId");
      if (!rawOrganizationId || !/^[1-9]\d*$/.test(rawOrganizationId)) {
        return new Response(JSON.stringify({ error: "organizationId must be a valid number" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const organizationId = Number(rawOrganizationId);
      if (!Number.isSafeInteger(organizationId)) {
        return new Response(JSON.stringify({ error: "organizationId must be a valid number" }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const windowResult = parseDeltaHistoryWindow({
        period: url.searchParams.get("period"),
        month: url.searchParams.get("month"),
        year: url.searchParams.get("year"),
      });
      if (!windowResult.ok) {
        return new Response(JSON.stringify({ error: windowResult.error }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      const summaryResult = await this.deltaService.getInfrastructureSummary(
        organizationId,
        context.tenantId,
        context.userId,
        windowResult.value,
      );
      if (summaryResult === null) {
        return new Response(JSON.stringify({ error: "Organization not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(
        JSON.stringify({
          success: true,
          data: summaryResult.summary,
          meta: {
            period: windowResult.value.period,
            ...(windowResult.value.period === "last_scan"
              ? { scanId: summaryResult.selectedScanId }
              : windowResult.value.from && windowResult.value.to
                ? {
                    from: windowResult.value.from.toISOString(),
                    to: windowResult.value.to.toISOString(),
                  }
                : {}),
          },
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[DELTA_SUMMARY_ERROR]:", message);
      return new Response(JSON.stringify({ error: ERROR.INTERNAL_SERVER_ERROR }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  };
}
