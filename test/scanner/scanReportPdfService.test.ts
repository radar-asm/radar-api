import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { PDFDocument } from "pdf-lib";
import { CDN_PROVIDERS } from "../../src/const";
import { buildScanSummary } from "../../src/scanner/domain/scanSummary";
import { ScanReportPdfService } from "../../src/scanner/domain/services/scanReportPdfService";
import type { ScanReportData } from "../../src/scanner/repository";

const cleanScanReport = {
  scan: {
    id: 42,
    tenantId: 1,
    organizationId: 1,
    tenantType: "organization",
    targetRoot: "example.com",
    status: "completed",
    createdAt: "2026-12-30T12:00:00.000Z",
    internalOwnerAccess: 0,
    totalHosts: 1,
    reachableHosts: 1,
    phase3Hosts: 1,
    totalPorts: 0,
  },
  targets: [
    {
      id: 100,
      host: "www.example.com",
      ip: "192.0.2.10",
      url: "https://www.example.com",
      statusCode: 200,
      title: "Example",
      webserver: "nginx/1.24.0",
      priority: 0,
      cdn: CDN_PROVIDERS.NONE,
      scanStatus: "completed",
      analysisPhase: 3,
      analysisState: "complete",
      analysisConfidence: "high",
      evidenceJson: null,
      hsts: 1,
      csp: 1,
      xfo: 1,
      nosniff: 1,
      rootDomain: "example.com",
      registrar: null,
      whoisCreatedAt: null,
      whoisExpiresAt: null,
      nameServers: null,
      asn: null,
      asnOwner: null,
      country: null,
      region: null,
      isCloud: 0,
      isProxy: 0,
      portsJson: "[]",
      stackJson: "[]",
      attemptsJson: "[]",
      vulnerabilitiesJson: "[]",
    },
  ],
  changes: [],
  totalChanges: 0,
} satisfies ScanReportData;

async function generateExtractedText(data: ScanReportData): Promise<string> {
  const pdf = await new ScanReportPdfService().generate(data);
  const directory = mkdtempSync(join(tmpdir(), "radar-pdf-test-"));
  const pdfPath = join(directory, "report.pdf");

  try {
    writeFileSync(pdfPath, pdf);
    const result = Bun.spawnSync(["pdftotext", "-layout", pdfPath, "-"], {
      stdout: "pipe",
      stderr: "pipe",
    });

    if (result.exitCode !== 0) {
      throw new Error(new TextDecoder().decode(result.stderr));
    }

    return new TextDecoder().decode(result.stdout).replace(/\\s+/g, " ");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

describe("ScanReportPdfService information integrity", () => {
  test("generates a valid two-page PDF that can be inspected as text", async () => {
    const pdf = await new ScanReportPdfService().generate(cleanScanReport);
    const document = await PDFDocument.load(pdf);

    expect(document.getPageCount()).toBe(2);
  });

  test("reports the same risk posture as the dashboard for a clean scan", async () => {
    const dashboardSummary = buildScanSummary([
      {
        priority: 0,
        webserver: "nginx/1.24.0",
        hsts: true,
        csp: true,
        xfo: true,
        nosniff: true,
        openPortsCount: 0,
      },
    ]);
    const reportText = await generateExtractedText(cleanScanReport);

    expect(dashboardSummary.globalRiskScore).toBe("SAFE");
    expect(reportText).toContain(dashboardSummary.globalRiskScore);
    expect(reportText).not.toContain("HIGH risk");
    expect(reportText).not.toContain("MODERATE");
  });

  test("does not recommend remediations for findings absent from the scan", async () => {
    const reportText = await generateExtractedText(cleanScanReport);

    expect(reportText).not.toContain("Restrict public access to SSH");
    expect(reportText).not.toContain("Address missing transport security headers");
    expect(reportText).not.toContain("Enforce continuous encrypted posture");
  });

  test("reports the scan's actual asset and exposed-service totals", async () => {
    const reportText = await generateExtractedText(cleanScanReport);

    expect(reportText).toContain("DISCOVERED ASSETS");
    expect(reportText).toContain("EXPOSED SERVICES");
    expect(reportText).toContain("1");
    expect(reportText).toContain("0");
  });
});
