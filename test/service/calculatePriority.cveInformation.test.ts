import { describe, expect, test } from "bun:test";
import type { VulnerabilityRecord } from "../../helpers/cveService";
import { buildRiskContext } from "../../src/scanner/domain/heuristics/buildRiskContext";
import {
  calculateRiskBreakdown,
  calculateRiskTotal,
  summarizeVulnerabilities,
} from "../../src/scanner/domain/heuristics/calculatePriority";
import { createTarget } from "./calculatePriority.test";

function createVulnerability(
  cve_id: string,
  severity: VulnerabilityRecord["severity"],
  score: number | null = null,
): VulnerabilityRecord {
  return {
    cve_id,
    severity,
    score,
    description: "",
  };
}

describe("summarizeVulnerabilities", () => {
  test("returns zero counts when no vulnerabilities are present", () => {
    expect(summarizeVulnerabilities([])).toEqual({
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      unknown: 0,
    });
  });

  test("counts unique CVEs by severity, including UNKNOWN", () => {
    const vulnerabilities: VulnerabilityRecord[] = [
      createVulnerability("CVE-2024-0001", "CRITICAL", 9.8),
      createVulnerability("CVE-2024-0002", "HIGH", 8.1),
      createVulnerability("CVE-2024-0003", "HIGH", 7.5),
      createVulnerability("CVE-2024-0004", "MEDIUM", 5.3),
      createVulnerability("CVE-2024-0005", "LOW", 2.1),
      createVulnerability("CVE-2024-0006", "UNKNOWN"),
    ];

    const summary = summarizeVulnerabilities(vulnerabilities);

    expect(summary).toEqual({
      total: 6,
      critical: 1,
      high: 2,
      medium: 1,
      low: 1,
      unknown: 1,
    });

    expect(
      summary.critical + summary.high + summary.medium + summary.low + summary.unknown,
    ).toBe(summary.total);
  });

  test("deduplicates CVE identifiers regardless of casing and surrounding whitespace", () => {
    const vulnerabilities: VulnerabilityRecord[] = [
      createVulnerability("CVE-2024-0001", "HIGH"),
      createVulnerability(" cve-2024-0001 ", "HIGH"),
      createVulnerability("CVE-2024-0002", "LOW"),
    ];

    expect(summarizeVulnerabilities(vulnerabilities)).toEqual({
      total: 2,
      critical: 0,
      high: 1,
      medium: 0,
      low: 1,
      unknown: 0,
    });
  });

  test("keeps the highest severity when a CVE appears more than once", () => {
    const vulnerabilities: VulnerabilityRecord[] = [
      createVulnerability("CVE-2024-0001", "LOW"),
      createVulnerability("CVE-2024-0001", "CRITICAL"),
      createVulnerability("CVE-2024-0002", "MEDIUM"),
      createVulnerability("CVE-2024-0002", "HIGH"),
    ];

    expect(summarizeVulnerabilities(vulnerabilities)).toEqual({
      total: 2,
      critical: 1,
      high: 1,
      medium: 0,
      low: 0,
      unknown: 0,
    });
  });
});

describe("calculateRiskBreakdown CVE integration", () => {
  test("adds the bounded severity contribution to the aggregate temperature", () => {
    const target = createTarget("apache.example", {
      vulnerabilities: [
        createVulnerability("CVE-2024-0001", "CRITICAL", 9.8),
        createVulnerability("CVE-2024-0002", "HIGH", 8.1),
        createVulnerability("CVE-2024-0003", "HIGH", 7.5),
      ],
    });

    const context = buildRiskContext(target);
    const breakdown = calculateRiskBreakdown(context);

    expect(breakdown.vulnerabilities).toEqual({
      total: 3,
      critical: 1,
      high: 2,
      medium: 0,
      low: 0,
      unknown: 0,
    });
    expect(breakdown.vulnerabilityRisk).toBe(45);

    const baselineTarget = { ...target, vulnerabilities: [] };
    const baselineTotal = calculateRiskTotal(buildRiskContext(baselineTarget));

    expect(calculateRiskTotal(context)).toBe(baselineTotal + 45);
  });

  test("weights each reported severity conservatively", () => {
    const cases: {
      severity: VulnerabilityRecord["severity"];
      score: number | null;
      expectedRisk: number;
    }[] = [
      { severity: "CRITICAL", score: 9.8, expectedRisk: 23 },
      { severity: "HIGH", score: 8.1, expectedRisk: 15 },
      { severity: "MEDIUM", score: 5.3, expectedRisk: 6 },
      { severity: "LOW", score: 2.1, expectedRisk: 1 },
      { severity: "UNKNOWN", score: null, expectedRisk: 0 },
    ];

    for (const [index, item] of cases.entries()) {
      const target = createTarget("node.example", {
        vulnerabilities: [
          createVulnerability(`CVE-2024-001${index}`, item.severity, item.score),
        ],
      });

      expect(
        calculateRiskBreakdown(buildRiskContext(target)).vulnerabilityRisk,
      ).toBe(item.expectedRisk);
    }
  });

  test("deduplicates CVEs before applying their risk contribution", () => {
    const target = createTarget("node.example", {
      vulnerabilities: [
        createVulnerability("CVE-2024-0001", "LOW", 2.1),
        createVulnerability("CVE-2024-0001", "CRITICAL", 9.8),
        createVulnerability("CVE-2024-0001", "HIGH", 8.1),
      ],
    });

    const breakdown = calculateRiskBreakdown(buildRiskContext(target));

    expect(breakdown.vulnerabilities.total).toBe(1);
    expect(breakdown.vulnerabilities.critical).toBe(1);
    expect(breakdown.vulnerabilityRisk).toBe(23);
  });

  test("caps the total CVE contribution at 45 points", () => {
    const target = createTarget("node.example", {
      vulnerabilities: [
        createVulnerability("CVE-2024-0001", "CRITICAL", 9.8),
        createVulnerability("CVE-2024-0002", "CRITICAL", 9.8),
        createVulnerability("CVE-2024-0003", "CRITICAL", 9.8),
      ],
    });

    const breakdown = calculateRiskBreakdown(buildRiskContext(target));

    expect(breakdown.vulnerabilities.critical).toBe(3);
    expect(breakdown.vulnerabilityRisk).toBe(45);
  });
});
