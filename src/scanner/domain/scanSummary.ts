import type { ScanSummary } from "../../types";

export interface ScanSummaryTarget {
  priority: number;
  webserver: string | null;
  hsts: boolean | number | null;
  csp: boolean | number | null;
  xfo: boolean | number | null;
  nosniff: boolean | number | null;
  openPortsCount: number;
}

export function buildScanSummary(targets: readonly ScanSummaryTarget[]): ScanSummary {
  const criticalHosts = targets.filter((target) => target.priority >= 2).length;
  const totalVulnerabilities = targets.reduce((total, target) => {
    const missingSecurityHeaders = [
      target.hsts,
      target.csp,
      target.xfo,
      target.nosniff,
    ].filter((header) => header === false || header === 0).length;

    return total + missingSecurityHeaders + target.openPortsCount;
  }, 0);
  const verifiedServers = targets.filter(
    (target) => target.webserver && /(?:\/|\s)\d+(?:\.\d+)*/.test(target.webserver),
  ).length;

  return {
    globalRiskScore: criticalHosts > 0 ? "HIGH" : "SAFE",
    totalAssets: targets.length,
    criticalHosts,
    totalVulnerabilities,
    verifiedServers,
  };
}
