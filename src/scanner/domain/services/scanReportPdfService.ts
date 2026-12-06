import { PDFDocument, StandardFonts, rgb, type PDFFont, type PDFPage } from "pdf-lib";

import type { VulnerabilityRecord } from "../../../../helpers/cveService";
import type { ScanReportData } from "../../repository";

type PortRow = {
  port: number;
  service: string | null;
  version: string | null;
};

type StackRow = {
  name: string;
  version: string | null;
};

type VulnerabilityRow = {
  cve_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
  score: number | null;
  description: string | null;
};

type ReportTarget = ScanReportData["targets"][number] & {
  vulnerabilitiesJson?: string | null;
};

type PdfColor = ReturnType<typeof rgb>;

const PAGE_WIDTH = 595.28;
const PAGE_HEIGHT = 841.89;
const MARGIN = 42;

// --- RADAR PALETTE ---
const BG_DARK = rgb(0.08, 0.09, 0.11);
const CARD_BG = rgb(0.95, 0.96, 0.97);
const ACCENT_ORANGE = rgb(1, 0.6, 0);
const ACCENT_RED = rgb(0.93, 0.26, 0.26);
const ACCENT_GREEN = rgb(0.12, 0.62, 0.38);
const TEXT_DARK = rgb(0.1, 0.12, 0.15);
const TEXT_MUTED = rgb(0.45, 0.5, 0.55);
const BAR_BG = rgb(0.88, 0.9, 0.92);
const LINE = rgb(0.85, 0.88, 0.9);
const WHITE = rgb(1, 1, 1);

const SEVERITY_ORDER: Record<VulnerabilityRow["severity"], number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  UNKNOWN: 1,
};

function parseJson<T>(value: string | null | undefined, fallback: T): T {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function clean(value: unknown): string {
  let raw: string;
  if (value === null || value === undefined) {
    raw = "";
  } else if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean" ||
    typeof value === "bigint"
  ) {
    raw = String(value);
  } else {
    raw = JSON.stringify(value) ?? "";
  }

  return raw
    .normalize("NFD")
    .replace(/\p{Diacritic}/gu, "")
    .replace(/[–—]/g, "-")
    .replace(/[“”]/g, '"')
    .replace(/[‘’]/g, "'")
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}
function fitText(text: string, font: PDFFont, size: number, width: number): string {
  let fitted = clean(text);
  const suffix = "...";
  if (width <= 0) return "";
  if (font.widthOfTextAtSize(fitted, size) <= width) return fitted;
  while (fitted.length > 0 && font.widthOfTextAtSize(`${fitted}${suffix}`, size) > width) {
    fitted = fitted.slice(0, -1);
  }
  return fitted ? `${fitted}${suffix}` : "";
}

function drawRule(page: PDFPage, y: number): void {
  page.drawLine({
    start: { x: MARGIN, y },
    end: { x: PAGE_WIDTH - MARGIN, y },
    thickness: 0.7,
    color: LINE,
  });
}

function parsePorts(target: ReportTarget): PortRow[] {
  return parseJson<PortRow[]>(target.portsJson, []);
}

function parseStack(target: ReportTarget): StackRow[] {
  return parseJson<StackRow[]>(target.stackJson, []);
}

function parseVulnerabilities(target: ReportTarget): VulnerabilityRecord[] {
  return parseJson<VulnerabilityRecord[]>(target.vulnerabilitiesJson, []);
}

function collectVulnerabilities(targets: ReportTarget[]): VulnerabilityRecord[] {
  return targets.flatMap((target): VulnerabilityRecord[] => parseVulnerabilities(target));
}

function getHighestSeverity(
  vulnerabilities: VulnerabilityRecord[],
): VulnerabilityRecord["severity"] | null {
  if (vulnerabilities.length === 0) return null;
  return vulnerabilities.reduce(
    (highest, current): VulnerabilityRecord["severity"] =>
      SEVERITY_ORDER[current.severity] > SEVERITY_ORDER[highest] ? current.severity : highest,
    vulnerabilities[0]!.severity,
  );
}
function drawSectionTitle(page: PDFPage, title: string, y: number, font: PDFFont): number {
  page.drawText(clean(title).toUpperCase(), {
    x: MARGIN,
    y,
    font,
    size: 9,
    color: ACCENT_ORANGE,
  });
  drawRule(page, y - 5);
  return y - 18;
}

function drawWrapped(
  page: PDFPage,
  text: string,
  x: number,
  y: number,
  width: number,
  font: PDFFont,
  size: number,
  color: PdfColor = TEXT_DARK,
): number {
  const words = clean(text).split(" ").filter(Boolean);
  let line = "";
  let cursor = y;

  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (font.widthOfTextAtSize(candidate, size) > width && line) {
      page.drawText(line, { x, y: cursor, font, size, color });
      cursor -= size + 3;
      line = word;
    } else {
      line = candidate;
    }
  }

  if (line) {
    page.drawText(fitText(line, font, size, width), {
      x,
      y: cursor,
      font,
      size,
      color,
    });
    cursor -= size + 3;
  }
  return cursor;
}

function drawBarChart(
  page: PDFPage,
  title: string,
  entries: Array<{ label: string; value: number; color?: PdfColor }>,
  x: number,
  y: number,
  width: number,
  bold: PDFFont,
  regular: PDFFont,
): number {
  page.drawText(clean(title), { x, y, font: bold, size: 9, color: TEXT_DARK });
  let cursor = y - 14;
  const labelWidth = 95;
  const barWidth = width - labelWidth - 25;
  const maxValue = Math.max(1, ...entries.map((entry): number => entry.value));

  for (const entry of entries) {
    page.drawText(fitText(entry.label, regular, 7.5, labelWidth - 5), {
      x,
      y: cursor + 1,
      font: regular,
      size: 7.5,
      color: TEXT_MUTED,
    });
    page.drawRectangle({
      x: x + labelWidth,
      y: cursor,
      width: barWidth,
      height: 8,
      color: BAR_BG,
    });
    if (entry.value > 0) {
      page.drawRectangle({
        x: x + labelWidth,
        y: cursor,
        width: Math.max(2, (entry.value / maxValue) * barWidth),
        height: 8,
        color: entry.color ?? ACCENT_ORANGE,
      });
    }
    page.drawText(String(entry.value), {
      x: x + labelWidth + barWidth + 6,
      y: cursor + 1,
      font: bold,
      size: 7.5,
      color: TEXT_DARK,
    });
    cursor -= 13;
  }
  return cursor;
}

function getPortHostCount(targets: ReportTarget[], portNumber: number): number {
  return targets.filter((target): boolean =>
    parsePorts(target).some((port): boolean => port.port === portNumber),
  ).length;
}

function getSeverityColor(severity: VulnerabilityRow["severity"]): PdfColor {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return ACCENT_RED;
    case "MEDIUM":
      return ACCENT_ORANGE;
    case "LOW":
      return ACCENT_GREEN;
    default:
      return TEXT_MUTED;
  }
}

// --- PÁGINA 1: RESUMEN EJECUTIVO, KPIS Y GRÁFICOS (Estructura idéntica al modelo enterprise) ---
function drawExecutiveSummaryPage(
  doc: PDFDocument,
  data: ScanReportData,
  regular: PDFFont,
  bold: PDFFont,
): void {
  const page = doc.addPage([PAGE_WIDTH, PAGE_HEIGHT]);
  const targets = data.targets as ReportTarget[];

  // Header Oscuro Ejecutivo
  page.drawRectangle({
    x: 0,
    y: PAGE_HEIGHT - 110,
    width: PAGE_WIDTH,
    height: 110,
    color: BG_DARK,
  });

  page.drawText("RADAR // ATTACK SURFACE GOVERNANCE", {
    x: MARGIN,
    y: PAGE_HEIGHT - 35,
    font: bold,
    size: 8.5,
    color: ACCENT_ORANGE,
  });

  page.drawText(
    fitText(
      `Executive Exposure Report: ${data.scan.targetRoot}`,
      bold,
      18,
      PAGE_WIDTH - 2 * MARGIN,
    ),
    {
      x: MARGIN,
      y: PAGE_HEIGHT - 62,
      font: bold,
      size: 18,
      color: WHITE,
    },
  );

  page.drawText(
    `Scan #${data.scan.id} | Status: ${clean(data.scan.status).toUpperCase()} | Date: ${clean(data.scan.createdAt)}`,
    {
      x: MARGIN,
      y: PAGE_HEIGHT - 82,
      font: regular,
      size: 8.5,
      color: rgb(0.8, 0.8, 0.8),
    },
  );

  let y = PAGE_HEIGHT - 126;

  const missingHsts = targets.filter((target): boolean => target.hsts === 0).length;
  const missingCsp = targets.filter((target): boolean => target.csp === 0).length;
  const sshHosts = getPortHostCount(targets, 22);

  const allVulnerabilities = collectVulnerabilities(targets);
  const criticalCount = allVulnerabilities.filter((v): boolean => v.severity === "CRITICAL").length;
  const highCount = allVulnerabilities.filter((v): boolean => v.severity === "HIGH").length;
  const globalRisk =
    criticalCount > 0 ? "CRITICAL" : highCount > 0 || sshHosts > 0 ? "HIGH" : "MODERATE";
  const globalRiskColor =
    globalRisk === "CRITICAL" || globalRisk === "HIGH" ? ACCENT_RED : ACCENT_ORANGE;
  // 4 Tarjetas KPI Corporativas (Idénticas al modelo exacto)
  const kpis = [
    { label: "GLOBAL RISK", value: globalRisk, color: globalRiskColor },
    { label: "DISCOVERED ASSETS", value: String(data.scan.totalHosts), color: TEXT_DARK },
    { label: "EXPOSED SERVICES", value: String(data.scan.totalPorts), color: TEXT_DARK },
    {
      label: "CVE FINDINGS",
      value: String(allVulnerabilities.length),
      color: allVulnerabilities.length > 0 ? ACCENT_RED : TEXT_DARK,
    },
  ];

  const kpiGap = 8;
  const kpiWidth = (PAGE_WIDTH - 2 * MARGIN - 3 * kpiGap) / 4;

  for (let index = 0; index < kpis.length; index++) {
    const item = kpis[index]!;
    const x = MARGIN + index * (kpiWidth + kpiGap);

    page.drawRectangle({
      x,
      y: y - 36,
      width: kpiWidth,
      height: 36,
      color: CARD_BG,
    });

    page.drawText(item.value, {
      x: x + 8,
      y: y - 16,
      font: bold,
      size: 12,
      color: item.color,
    });

    page.drawText(item.label, {
      x: x + 8,
      y: y - 28,
      font: regular,
      size: 6.5,
      color: TEXT_MUTED,
    });
  }

  y -= 48;

  // Sección 1: Executive Summary & Exposure Posture
  y = drawSectionTitle(page, "1. Executive Summary & Exposure Posture", y, bold);

  const reachablePercentage =
    data.scan.totalHosts > 0
      ? Math.round((data.scan.reachableHosts / data.scan.totalHosts) * 100)
      : 0;

  const summaryText =
    `The security assessment of ${data.scan.targetRoot} mapped the external attack surface, identifying ${data.scan.totalHosts} discovered assets with ${reachablePercentage}% HTTP/HTTPS reachability and ${data.scan.totalPorts} exposed service observations. ` +
    `The overall posture is classified as HIGH risk driven by widespread remote administrative exposure (SSH) and gaps in modern edge security headers (${missingHsts} assets missing HSTS).`;

  y = drawWrapped(page, summaryText, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 8.5) - 10;

  // Gráficos de barras lado a lado (Puertos más frecuentes y Señales de seguridad)
  const topPorts = new Map<number, { count: number; service: string | null }>();
  for (const target of targets) {
    for (const port of parsePorts(target)) {
      const current = topPorts.get(port.port);
      topPorts.set(port.port, {
        count: (current?.count ?? 0) + 1,
        service: current?.service ?? port.service,
      });
    }
  }

  const portEntries = [...topPorts.entries()]
    .sort((a, b): number => b[1].count - a[1].count)
    .slice(0, 3)
    .map(
      ([port, info]: [number, { count: number; service: string | null }]): {
        label: string;
        value: number;
      } => ({
        label: `Port ${port} / ${info.service || "unknown"}`,
        value: info.count,
      }),
    );

  if (portEntries.length === 0) portEntries.push({ label: "No ports detected", value: 0 });

  const securityEntries = [
    { label: "Critical / High CVEs", value: criticalCount + highCount, color: ACCENT_RED },
    { label: "SSH Exposed (Port 22)", value: sshHosts, color: ACCENT_RED },
    { label: "Missing HSTS Header", value: missingHsts, color: ACCENT_ORANGE },
    { label: "Missing CSP Header", value: missingCsp, color: ACCENT_ORANGE },
  ];

  const chartStartY = y;
  const leftEnd = drawBarChart(
    page,
    "Most Frequent Exposed Ports",
    portEntries,
    MARGIN,
    chartStartY,
    240,
    bold,
    regular,
  );
  const rightEnd = drawBarChart(
    page,
    "Security Signals & Gaps",
    securityEntries,
    MARGIN + 260,
    chartStartY,
    240,
    bold,
    regular,
  );

  y = Math.min(leftEnd, rightEnd) - 12;

  // Sección 2: Review & Remediation Priorities (Plan de Acción Inmediato)
  y = drawSectionTitle(page, "2. Review & Remediation Priorities (Top 3 for Engineering)", y, bold);

  const priorities = [
    `1. Restrict public access to SSH (Port 22): Detected open to the internet across ${sshHosts} assets. Enforce strict VPN tunnels or IP-based ACLs.`,
    `2. Address missing transport security headers: Implement HSTS and CSP policies on endpoints currently lacking edge protection (${missingHsts} assets affected).`,
    `3. Enforce continuous encrypted posture: Audit web services to guarantee automatic TLS redirection and eliminate plain HTTP exposure paths.`,
  ];

  for (const priority of priorities) {
    y = drawWrapped(page, priority, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 8) - 4;
  }
}

// --- PÁGINA 2: INFRAESTRUCTURA WHOIS Y TABLA DE INVENTARIO CONSOLIDADA ---
function drawInventoryAndContextPage(
  doc: PDFDocument,
  data: ScanReportData,
  regular: PDFFont,
  bold: PDFFont,
): void {
  const page = doc.addPage([PAGE_WIDTH, PAGE_HEIGHT]);
  const targets = data.targets as ReportTarget[];

  let y = PAGE_HEIGHT - 40;

  // Sección 3: Contexto de Registro e Infraestructura Raíz (Consolidado)
  y = drawSectionTitle(page, "3. Consolidated Infrastructure & Root WHOIS Context", y, bold);

  const rootTarget = targets[0];
  if (rootTarget) {
    const contextLines = [
      `Root Domain / Registrar: ${rootTarget.rootDomain || data.scan.targetRoot} - ${rootTarget.registrar || "Not specified"}`,
      `WHOIS Validity: ${rootTarget.whoisCreatedAt || "N/A"} to ${rootTarget.whoisExpiresAt || "N/A"}`,
      `Cloud / ASN Provider: ${rootTarget.asn || "N/A"} (${rootTarget.asnOwner || "Unknown Provider"}) [Country: ${rootTarget.country || "N/A"}]`,
      `Nameservers: ${clean(rootTarget.nameServers || "Not available")}`,
    ];

    for (const line of contextLines) {
      y = drawWrapped(page, line, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 8) - 3;
    }
  }

  y -= 8;

  // Sección 4: Prioritized Asset Inventory & CVE Mapping
  y = drawSectionTitle(page, "4. Prioritized Asset Inventory & Vulnerability Mapping", y, bold);

  // Tabla Header (Alineada perfectamente con las coordenadas de columnas)
  page.drawRectangle({
    x: MARGIN,
    y: y - 12,
    width: PAGE_WIDTH - 2 * MARGIN,
    height: 14,
    color: BG_DARK,
  });

  page.drawText("SUBDOMAIN / HOST", {
    x: MARGIN + 4,
    y: y - 9,
    font: bold,
    size: 7.5,
    color: WHITE,
  });
  page.drawText("STACK / PORTS", {
    x: MARGIN + 175,
    y: y - 9,
    font: bold,
    size: 7.5,
    color: WHITE,
  });
  page.drawText("CVES DETECTED", {
    x: MARGIN + 325,
    y: y - 9,
    font: bold,
    size: 7.5,
    color: WHITE,
  });
  page.drawText("SEVERITY", { x: MARGIN + 450, y: y - 9, font: bold, size: 7.5, color: WHITE });

  y -= 20;

  // Renderizar filas de activos (hasta 22 filas para asegurar que quepan limpiamente en la Página 2)
  const displayTargets = targets.slice(0, 22);
  let renderedTargets = 0;

  for (const target of displayTargets) {
    if (y < 50) break;

    const stack =
      parseStack(target)
        .map((item): string => `${item.name}${item.version ? ` ${item.version}` : ""}`)
        .join(", ") ||
      target.webserver ||
      "Standard HTTP";

    const vulnerabilities = parseVulnerabilities(target);
    const cveIds = vulnerabilities.map((v): string => v.cve_id);
    const cves =
      cveIds.length === 0
        ? "None detected"
        : cveIds.length <= 2
          ? cveIds.join(", ")
          : `${cveIds.slice(0, 2).join(", ")} (+${cveIds.length - 2})`;
    const severity = getHighestSeverity(vulnerabilities);
    const severityLabel = severity ?? "NONE";
    const severityColor = severity ? getSeverityColor(severity) : TEXT_MUTED;

    page.drawText(fitText(target.host, bold, 7.5, 165), {
      x: MARGIN + 4,
      y,
      font: bold,
      size: 7.5,
      color: TEXT_DARK,
    });
    page.drawText(fitText(stack, regular, 7, 140), {
      x: MARGIN + 175,
      y,
      font: regular,
      size: 7,
      color: TEXT_MUTED,
    });
    page.drawText(fitText(cves, regular, 7, 115), {
      x: MARGIN + 325,
      y,
      font: regular,
      size: 7,
      color: severityColor,
    });
    page.drawText(severityLabel, {
      x: MARGIN + 450,
      y,
      font: bold,
      size: 7.5,
      color: severityColor,
    });

    y -= 15;
    drawRule(page, y + 4);
    renderedTargets++;
  }

  if (targets.length > renderedTargets) {
    y -= 8;

    page.drawText(
      `Showing ${renderedTargets} of ${targets.length} assets. Full inventory available via platform export.`,
      {
        x: MARGIN,
        y,
        font: regular,
        size: 7,
        color: TEXT_MUTED,
      },
    );
  }
}

export class ScanReportPdfService {
  async generate(data: ScanReportData): Promise<Uint8Array> {
    const doc = await PDFDocument.create();

    doc.setTitle(`RADAR Executive Report - ${data.scan.targetRoot}`);
    doc.setSubject("Executive Attack Surface Governance & Risk Prioritization");
    doc.setCreator("RADAR ASM Platform");
    doc.setCreationDate(new Date());

    const regular = await doc.embedFont(StandardFonts.Helvetica);
    const bold = await doc.embedFont(StandardFonts.HelveticaBold);

    // Generar estructura estricta de exactamente 2 páginas (CISO Ready)
    drawExecutiveSummaryPage(doc, data, regular, bold);
    drawInventoryAndContextPage(doc, data, regular, bold);

    const pages = doc.getPages();
    pages.forEach((page, index): void => {
      page.drawText(`RADAR // Scan #${data.scan.id} | Page ${index + 1} of ${pages.length}`, {
        x: MARGIN,
        y: 18,
        font: regular,
        size: 7,
        color: TEXT_MUTED,
      });
    });

    return doc.save();
  }
}
