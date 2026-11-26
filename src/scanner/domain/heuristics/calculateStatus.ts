import type { AnalyzedTarget, HttpIntel, Technology } from "../../../types";

export function calculateStatus(item: AnalyzedTarget): 0 | 1 {
  const ip = item.ip?.trim();
  if (!ip || ip === "0.0.0.0") {
    return 0;
  }

  const httpStatus = item.http_intel?.status ?? item.status_code ?? 0;

  // Si hay un intento de bypass que obtuvo respuesta HTTP válida (2xx-4xx), la app responde
  const hasSuccessfulBypass = item.http_intel?.attempts?.some(
    (a) => a.status >= 200 && a.status < 500,
  );

  // Sin código HTTP válido -> muerta
  if (httpStatus <= 0 || httpStatus >= 600) {
    return hasSuccessfulBypass ? 1 : 0;
  }

  // Gateway / servicio caído o timeout -> muerta salvo bypass exitoso
  if (httpStatus === 502 || httpStatus === 503 || httpStatus === 504) {
    return hasSuccessfulBypass ? 1 : 0;
  }

  // Error explícito de red sin status de aplicación
  if (item.http_intel?.error && httpStatus >= 500) {
    return hasSuccessfulBypass ? 1 : 0;
  }

  // 2xx, 3xx, 4xx y 500/501/etc. con IP válida y status > 0: hay respuesta HTTP de app/server
  return 1;
}

export function getServerInfo(
  item: AnalyzedTarget,
  intel: Partial<HttpIntel>,
  stack: Technology[],
): {
  serverInfo: string;
  formatSec: (val: boolean | undefined) => string | boolean;
  techSummary: string;
} {
  const serverInfo =
    item.webserver && item.webserver !== "N/A" ? item.webserver : intel.server || "???";

  const formatSec = (val: boolean | undefined): string | boolean => {
    if (intel.error === "Unreachable") return "--";
    return val ? true : false;
  };

  const techSummary =
    stack.length > 0
      ? stack
          .map((t: Technology): string => t.name)
          .join(", ")
          .slice(0, 30)
      : "--";

  return {
    serverInfo,
    formatSec,
    techSummary,
  };
}
