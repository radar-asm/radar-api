import type { AnalyzedTarget, HttpIntel, Technology } from "../../../types";

export function calculateStatus(item: AnalyzedTarget): number {
  if (item.ip === "0.0.0.0") {
    return 0; // DEAD
  }

  return item.http_intel?.status || item.status_code || 1; //ERR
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
