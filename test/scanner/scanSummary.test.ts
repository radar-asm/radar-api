import { describe, expect, test } from "bun:test";
import { buildScanSummary, type ScanSummaryTarget } from "../../src/scanner/domain/scanSummary";

const target = (overrides: Partial<ScanSummaryTarget> = {}): ScanSummaryTarget => ({
  priority: 0,
  webserver: null,
  hsts: true,
  csp: true,
  xfo: true,
  nosniff: true,
  openPortsCount: 0,
  ...overrides,
});

describe("buildScanSummary scan completion contract", () => {
  test("returns a complete summary for an empty completed scan", () => {
    expect(buildScanSummary([])).toEqual({
      globalRiskScore: "SAFE",
      totalAssets: 0,
      criticalHosts: 0,
      totalVulnerabilities: 0,
      verifiedServers: 0,
    });
  });

  test("derives Action Required risk from finalized target priority", () => {
    const summary = buildScanSummary([target({ priority: 2 }), target({ priority: 1 })]);

    expect(summary.globalRiskScore).toBe("HIGH");
    expect(summary.totalAssets).toBe(2);
    expect(summary.criticalHosts).toBe(1);
  });

  test("counts missing headers and open ports without losing the risk field", () => {
    const summary = buildScanSummary([
      target({
        priority: 2,
        hsts: false,
        csp: 0,
        xfo: null,
        nosniff: true,
        openPortsCount: 3,
        webserver: "nginx/1.24",
      }),
    ]);

    expect(summary).toEqual({
      globalRiskScore: "HIGH",
      totalAssets: 1,
      criticalHosts: 1,
      totalVulnerabilities: 5,
      verifiedServers: 1,
    });
  });
});
