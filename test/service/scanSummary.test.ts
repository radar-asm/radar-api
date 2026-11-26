import { describe, expect, test } from "bun:test";
import { buildScanSummary } from "../../src/scanner/domain/scanSummary";

describe("buildScanSummary", (): void => {
  test("aggregates card metrics from the complete persisted target set", (): void => {
    const summary = buildScanSummary([
      {
        priority: 3,
        webserver: "Apache/2.4.5",
        hsts: 0,
        csp: 1,
        xfo: 0,
        nosniff: null,
        openPortsCount: 2,
      },
      {
        priority: 1,
        webserver: "nginx 1.25.0",
        hsts: 1,
        csp: 0,
        xfo: 0,
        nosniff: 0,
        openPortsCount: 1,
      },
      {
        priority: 0,
        webserver: "Unknown",
        hsts: null,
        csp: null,
        xfo: null,
        nosniff: null,
        openPortsCount: 0,
      },
    ]);

    expect(summary).toEqual({
      globalRiskScore: "HIGH",
      totalAssets: 3,
      criticalHosts: 1,
      totalVulnerabilities: 8,
      verifiedServers: 2,
    });
  });

  test("does not classify unknown headers as missing or an empty scan as high risk", (): void => {
    expect(buildScanSummary([])).toEqual({
      globalRiskScore: "SAFE",
      totalAssets: 0,
      criticalHosts: 0,
      totalVulnerabilities: 0,
      verifiedServers: 0,
    });
  });
});
