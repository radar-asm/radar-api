import { PDFDocument, StandardFonts, rgb, type PDFFont, type PDFPage } from "pdf-lib";
import type { ScanReportData } from "../../repository";

type JsonRecord = Record<string, unknown>;
type PortRow = { port: number; service: string | null; version: string | null };
type StackRow = { name: string; version: string | null };
type AttemptRow = {
  ordinal: number;
  kind: string;
  method: string;
  requestHeader: string | null;
  statusCode: number | null;
  sizeBytes: number | null;
  sizeComplete: number | null;
  error: string | null;
  attemptedAt: string;
};

const PAGE_WIDTH = 595.28;
const PAGE_HEIGHT = 841.89;
const MARGIN = 42;

// --- PALETA RADAR ---
const BG_DARK = rgb(0.08, 0.09, 0.11); // #14171c - Header principal estilo Radar
const CARD_BG = rgb(0.95, 0.96, 0.97); // #f2f4f7 - Fondos para tarjetas KPI
const ACCENT_ORANGE = rgb(1, 0.6, 0); // #ff9900 - Naranja primario Radar
const ACCENT_RED = rgb(0.93, 0.26, 0.26); // #ef4444 - Alerta / High priority
const TEXT_DARK = rgb(0.1, 0.12, 0.15); // #1a1f26 - Texto principal
const TEXT_MUTED = rgb(0.45, 0.5, 0.55); // #73808c - Subtítulos / Muted
const BAR_BG = rgb(0.88, 0.9, 0.92); // Fondo de barras en los gráficos
const LINE = rgb(0.85, 0.88, 0.9); // Separadores lineales
const WHITE = rgb(1, 1, 1);

function parseJson<T>(value: string, fallback: T): T {
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function clean(value: unknown): string {
  let sanitized = "";
  for (const character of String(value ?? "")) {
    const code = character.charCodeAt(0);
    sanitized += code < 32 || code === 127 ? " " : character;
  }
  return sanitized.replace(/\s+/g, " ").trim();
}

function fitText(text: string, font: PDFFont, size: number, width: number): string {
  let fitted = clean(text);
  while (fitted && font.widthOfTextAtSize(fitted, size) > width) {
    fitted = `${fitted.slice(0, -2)}...`;
  }
  return fitted;
}

function drawText(
  page: PDFPage,
  text: string,
  x: number,
  y: number,
  font: PDFFont,
  size: number,
  color = TEXT_DARK,
): void {
  page.drawText(fitText(text, font, size, PAGE_WIDTH - MARGIN - x), { x, y, font, size, color });
}

function drawRule(page: PDFPage, y: number): void {
  page.drawLine({
    start: { x: MARGIN, y },
    end: { x: PAGE_WIDTH - MARGIN, y },
    thickness: 0.7,
    color: LINE,
  });
}

function parsePorts(target: ScanReportData["targets"][number]): PortRow[] {
  return parseJson<PortRow[]>(target.portsJson, []);
}

function parseStack(target: ScanReportData["targets"][number]): StackRow[] {
  return parseJson<StackRow[]>(target.stackJson, []);
}

function parseAttempts(target: ScanReportData["targets"][number]): AttemptRow[] {
  return parseJson<AttemptRow[]>(target.attemptsJson, []);
}

function parseEvidence(value: string | null): JsonRecord {
  return value ? parseJson<JsonRecord>(value, {}) : {};
}

function drawSectionTitle(page: PDFPage, title: string, y: number, font: PDFFont): number {
  drawText(page, title.toUpperCase(), MARGIN, y, font, 9, ACCENT_ORANGE);
  drawRule(page, y - 5);
  return y - 20;
}

function drawWrapped(
  page: PDFPage,
  text: string,
  x: number,
  y: number,
  width: number,
  font: PDFFont,
  size: number,
  color = TEXT_DARK,
): number {
  const words = clean(text).split(" ");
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
    page.drawText(line, { x, y: cursor, font, size, color });
    cursor -= size + 3;
  }
  return cursor;
}

function drawKeyValue(
  page: PDFPage,
  label: string,
  value: string,
  y: number,
  regular: PDFFont,
  bold: PDFFont,
): number {
  drawText(page, label, MARGIN, y, bold, 8, TEXT_MUTED);
  return (
    drawWrapped(
      page,
      value || "No disponible en este scan",
      MARGIN + 120,
      y,
      PAGE_WIDTH - MARGIN - (MARGIN + 120),
      regular,
      8.5,
    ) - 2
  );
}

function drawBarChart(
  page: PDFPage,
  title: string,
  entries: Array<{ label: string; value: number; color?: ReturnType<typeof rgb> }>,
  x: number,
  y: number,
  width: number,
  bold: PDFFont,
  regular: PDFFont,
): number {
  page.drawText(title, { x, y, font: bold, size: 9, color: TEXT_DARK });
  let cursor = y - 16;
  const labelWidth = 80;
  const barWidth = width - labelWidth - 30;
  const maxValue = Math.max(1, ...entries.map((entry): number => entry.value));

  for (const entry of entries) {
    page.drawText(fitText(entry.label, regular, 8, labelWidth - 5), {
      x,
      y: cursor + 1,
      font: regular,
      size: 8,
      color: TEXT_MUTED,
    });
    page.drawRectangle({ x: x + labelWidth, y: cursor, width: barWidth, height: 9, color: BAR_BG });
    if (entry.value > 0) {
      page.drawRectangle({
        x: x + labelWidth,
        y: cursor,
        width: Math.max(2, (entry.value / maxValue) * barWidth),
        height: 9,
        color: entry.color || ACCENT_ORANGE,
      });
    }
    page.drawText(String(entry.value), {
      x: x + labelWidth + barWidth + 6,
      y: cursor + 1,
      font: bold,
      size: 8,
      color: TEXT_DARK,
    });
    cursor -= 15;
  }
  return cursor;
}

function groupCount(
  targets: ScanReportData["targets"],
  key: (target: ScanReportData["targets"][number]) => string,
): Map<string, number> {
  const result = new Map<string, number>();
  for (const target of targets) result.set(key(target), (result.get(key(target)) || 0) + 1);
  return result;
}

function getTrustLabel(phase: number): string {
  if (phase >= 3) return "Media - fase 3 (deep/Nmap intentado)";
  if (phase >= 2) return "Baja - fase 2 solamente";
  return "No determinada - fase no registrada";
}

function drawSummaryPage(
  doc: PDFDocument,
  data: ScanReportData,
  regular: PDFFont,
  bold: PDFFont,
): void {
  const page = doc.addPage([PAGE_WIDTH, PAGE_HEIGHT]);

  // Header oscuro al estilo Radar
  page.drawRectangle({
    x: 0,
    y: PAGE_HEIGHT - 120,
    width: PAGE_WIDTH,
    height: 120,
    color: BG_DARK,
  });

  page.drawText("RADAR | INFORME DE SUPERFICIE DE ATAQUE", {
    x: MARGIN,
    y: PAGE_HEIGHT - 40,
    font: bold,
    size: 9,
    color: ACCENT_ORANGE,
  });

  page.drawText(fitText(data.scan.targetRoot, bold, 22, PAGE_WIDTH - 2 * MARGIN), {
    x: MARGIN,
    y: PAGE_HEIGHT - 72,
    font: bold,
    size: 22,
    color: WHITE,
  });

  page.drawText(`Scan #${data.scan.id}   |   ESTADO: ${clean(data.scan.status).toUpperCase()}`, {
    x: MARGIN,
    y: PAGE_HEIGHT - 98,
    font: regular,
    size: 9,
    color: rgb(0.8, 0.8, 0.8),
  });

  let y = PAGE_HEIGHT - 140;

  const scanMode =
    data.scan.totalHosts === 0
      ? "No determinable: no hay hosts"
      : data.scan.phase3Hosts === 0
        ? "Fase 2 solamente (modo inferido)"
        : data.scan.phase3Hosts === data.scan.totalHosts
          ? "Fase 3/deep en todos los hosts (modo inferido)"
          : "Mixto: algunos hosts llegaron a fase 3/deep";

  y = drawKeyValue(page, "Creado", data.scan.createdAt, y, regular, bold);
  y = drawKeyValue(page, "Alcance inferido", scanMode, y, regular, bold);
  y = drawKeyValue(
    page,
    "Confianza del analisis",
    "Fase 2: baja; fase 3/deep: media",
    y,
    regular,
    bold,
  );
  y -= 12;

  // Tarjetas KPI
  const kpis = [
    { label: "HOSTS", value: data.scan.totalHosts },
    { label: "CON HTTP", value: data.scan.reachableHosts },
    { label: "FASE 3", value: data.scan.phase3Hosts },
    { label: "PUERTOS", value: data.scan.totalPorts },
  ];
  const kpiGap = 9;
  const kpiWidth = (PAGE_WIDTH - 2 * MARGIN - 3 * kpiGap) / 4;
  for (let index = 0; index < kpis.length; index++) {
    const item = kpis[index]!;
    const x = MARGIN + index * (kpiWidth + kpiGap);
    page.drawRectangle({ x, y: y - 42, width: kpiWidth, height: 42, color: CARD_BG });
    page.drawText(String(item.value), {
      x: x + 10,
      y: y - 20,
      font: bold,
      size: 15,
      color: TEXT_DARK,
    });
    page.drawText(item.label, { x: x + 10, y: y - 34, font: regular, size: 7, color: TEXT_MUTED });
  }
  y -= 60;

  // Gráficos alineados horizontalmente sin colisión
  const statusCounts = groupCount(data.targets, (target): string =>
    clean(target.scanStatus || "UNKNOWN").toUpperCase(),
  );
  const statuses = ["DONE", "PROCESSING", "FAILED", "PENDING"].map(
    (label): { label: string; value: number } => ({
      label,
      value: statusCounts.get(label) || 0,
    }),
  );

  const portCounts = new Map<number, number>();
  for (const target of data.targets) {
    for (const port of parsePorts(target))
      portCounts.set(port.port, (portCounts.get(port.port) || 0) + 1);
  }
  const topPorts = [...portCounts.entries()]
    .sort(
      (left: [number, number], right: [number, number]): number =>
        right[1] - left[1] || left[0] - right[0],
    )
    .slice(0, 4)
    .map(([port, count]): { label: string; value: number } => ({
      label: `Port ${port}`,
      value: count,
    }));
  if (topPorts.length === 0) topPorts.push({ label: "Sin puertos", value: 0 });

  const chartStartY = y;
  const leftChartEndY = drawBarChart(
    page,
    "Estado de los hosts",
    statuses,
    MARGIN,
    chartStartY,
    240,
    bold,
    regular,
  );
  const rightChartEndY = drawBarChart(
    page,
    "Puertos mas frecuentes",
    topPorts,
    MARGIN + 260,
    chartStartY,
    240,
    bold,
    regular,
  );

  // Asignar y al punto más bajo de ambos gráficos
  y = Math.min(leftChartEndY, rightChartEndY) - 15;

  y = drawSectionTitle(page, "Lectura y limites de evidencia", y, bold);
  const notes = [
    "OBSERVADO: estados HTTP, puertos, tecnologias, indicadores de presencia de headers y los intentos HTTP realmente persistidos.",
    "DERIVADO: el nivel de confianza se infiere por fase; fase 2 = baja y fase 3/deep = media.",
    "WHOIS: corresponde al dominio raiz registrado en el scan.",
    "NO DISPONIBLE: no se persisten vulnerabilidades ni los valores originales de todos los headers HTTP.",
  ];
  for (const note of notes) {
    page.drawText("-", { x: MARGIN, y, font: bold, size: 8, color: ACCENT_ORANGE });
    y = drawWrapped(page, note, MARGIN + 10, y, PAGE_WIDTH - 2 * MARGIN - 10, regular, 8) - 4;
  }

  y -= 8;
  y = drawSectionTitle(page, `Cambios registrados (${data.totalChanges})`, y, bold);
  const changes = data.changes.slice(0, 4);
  if (changes.length === 0) {
    drawText(page, "No hay cambios persistidos para este scan.", MARGIN, y, regular, 8, TEXT_MUTED);
  } else {
    for (const change of changes) {
      const description = `${change.createdAt} | ${change.host} | tipo ${change.changeType ?? "N/A"} | ${change.fieldChanged || "campo"}: ${change.oldValue || "(vacio)"} -> ${change.newValue || "(vacio)"}`;
      drawText(page, description, MARGIN, y, regular, 7.5, TEXT_DARK);
      y -= 12;
    }
    if (data.totalChanges > changes.length) {
      drawText(
        page,
        `Se muestran ${changes.length} de ${data.totalChanges} registros.`,
        MARGIN,
        y,
        regular,
        7,
        TEXT_MUTED,
      );
    }
  }
}

function drawTargetPage(
  doc: PDFDocument,
  target: ScanReportData["targets"][number],
  index: number,
  total: number,
  regular: PDFFont,
  bold: PDFFont,
): void {
  const page = doc.addPage([PAGE_WIDTH, PAGE_HEIGHT]);
  page.drawRectangle({ x: 0, y: PAGE_HEIGHT - 80, width: PAGE_WIDTH, height: 80, color: BG_DARK });
  page.drawText(`HOST ${index + 1} DE ${total}`, {
    x: MARGIN,
    y: PAGE_HEIGHT - 26,
    font: bold,
    size: 8,
    color: ACCENT_ORANGE,
  });
  page.drawText(fitText(target.host, bold, 18, PAGE_WIDTH - 2 * MARGIN), {
    x: MARGIN,
    y: PAGE_HEIGHT - 50,
    font: bold,
    size: 18,
    color: WHITE,
  });
  page.drawText(
    `Estado: ${target.scanStatus || "N/A"}  |  Confianza: ${getTrustLabel(target.analysisPhase)}`,
    {
      x: MARGIN,
      y: PAGE_HEIGHT - 68,
      font: regular,
      size: 8,
      color: rgb(0.8, 0.8, 0.8),
    },
  );

  let y = PAGE_HEIGHT - 100;
  y = drawSectionTitle(page, "Identificacion y resultado observado", y, bold);
  y = drawKeyValue(page, "IP observada", target.ip || "No disponible", y, regular, bold);
  y = drawKeyValue(page, "URL", target.url || "No disponible", y, regular, bold);
  y = drawKeyValue(
    page,
    "Respuesta HTTP",
    target.statusCode === null ? "No disponible" : String(target.statusCode),
    y,
    regular,
    bold,
  );
  y = drawKeyValue(page, "Titulo", target.title || "No disponible", y, regular, bold);
  y = drawKeyValue(page, "Servidor", target.webserver || "No disponible", y, regular, bold);
  y = drawKeyValue(page, "Prioridad", String(target.priority), y, regular, bold);
  y = drawKeyValue(
    page,
    "CDN",
    target.cdn ? "Detectado" : "No detectado / no disponible",
    y,
    regular,
    bold,
  );
  y -= 5;

  y = drawSectionTitle(page, "Indicadores de headers HTTP", y, bold);
  const headerIndicators = [
    `HSTS: ${target.hsts ? "presente" : "no detectado"}`,
    `CSP: ${target.csp ? "presente" : "no detectado"}`,
    `X-Frame-Options: ${target.xfo ? "presente" : "no detectado"}`,
    `X-Content-Type-Options: ${target.nosniff ? "presente" : "no detectado"}`,
  ];
  page.drawText(headerIndicators.join("   |   "), {
    x: MARGIN,
    y,
    font: regular,
    size: 8,
    color: TEXT_DARK,
  });
  y -= 14;
  y =
    drawWrapped(
      page,
      "Se informa presencia/ausencia segun los indicadores guardados.",
      MARGIN,
      y,
      PAGE_WIDTH - 2 * MARGIN,
      regular,
      7.5,
      TEXT_MUTED,
    ) - 6;

  y = drawSectionTitle(page, "Puertos y tecnologias observados", y, bold);
  const ports = parsePorts(target);
  const stack = parseStack(target);
  const portsText = ports.length
    ? ports
        .map(
          (port): string =>
            `${port.port}/${port.service || "desconocido"}${port.version ? ` ${port.version}` : ""}`,
        )
        .join("; ")
    : "No hay puertos guardados.";
  y =
    drawWrapped(page, `Puertos: ${portsText}`, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 8) - 4;

  const stackText = stack.length
    ? stack
        .map((item): string => `${item.name}${item.version ? ` ${item.version}` : ""}`)
        .join("; ")
    : "No hay tecnologias guardadas.";
  y =
    drawWrapped(page, `Tecnologias: ${stackText}`, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 8) -
    8;

  y = drawSectionTitle(page, "Infraestructura y WHOIS", y, bold);
  y = drawKeyValue(
    page,
    "ASN / titular IP",
    [target.asn, target.asnOwner].filter(Boolean).join(" / ") || "No disponible",
    y,
    regular,
    bold,
  );
  y = drawKeyValue(
    page,
    "Pais / region IP",
    [target.country, target.region].filter(Boolean).join(" / ") || "No disponible",
    y,
    regular,
    bold,
  );
  y = drawKeyValue(page, "Dominio WHOIS", target.rootDomain || "No disponible", y, regular, bold);
  y = drawKeyValue(page, "Registrador", target.registrar || "No disponible", y, regular, bold);
  y = drawKeyValue(
    page,
    "WHOIS creado / vence",
    [target.whoisCreatedAt, target.whoisExpiresAt].filter(Boolean).join(" / ") || "No disponible",
    y,
    regular,
    bold,
  );

  const nameServers = target.nameServers
    ? parseJson<string[]>(target.nameServers, target.nameServers.split(","))
        .map(clean)
        .filter(Boolean)
    : [];
  y =
    drawWrapped(
      page,
      `Name servers: ${nameServers.join(", ") || "No disponibles"}`,
      MARGIN,
      y,
      PAGE_WIDTH - 2 * MARGIN,
      regular,
      8,
    ) - 8;

  y = drawSectionTitle(page, "Intentos HTTP persistidos", y, bold);
  const attempts = parseAttempts(target);
  if (attempts.length === 0) {
    y =
      drawWrapped(
        page,
        "No hay intentos HTTP reales persistidos para este host.",
        MARGIN,
        y,
        PAGE_WIDTH - 2 * MARGIN,
        regular,
        8,
        TEXT_MUTED,
      ) - 4;
  } else {
    for (const attempt of attempts) {
      const status = attempt.statusCode === null ? "sin respuesta" : `HTTP ${attempt.statusCode}`;
      const size = attempt.sizeBytes === null ? "tamano N/A" : `${attempt.sizeBytes} bytes`;
      const line = `#${attempt.ordinal} ${attempt.kind} | ${attempt.method} | ${status} | ${size} | ${attempt.attemptedAt}`;
      page.drawText(fitText(line, bold, 7.2, PAGE_WIDTH - 2 * MARGIN), {
        x: MARGIN,
        y,
        font: bold,
        size: 7.2,
        color: TEXT_DARK,
      });
      y -= 10;
      if (attempt.requestHeader) {
        y =
          drawWrapped(
            page,
            `Header: ${attempt.requestHeader}`,
            MARGIN + 10,
            y,
            PAGE_WIDTH - 2 * MARGIN - 10,
            regular,
            7,
            TEXT_MUTED,
          ) - 2;
      }
      if (attempt.error) {
        y =
          drawWrapped(
            page,
            `Error: ${attempt.error}`,
            MARGIN + 10,
            y,
            PAGE_WIDTH - 2 * MARGIN - 10,
            regular,
            7,
            ACCENT_RED,
          ) - 2;
      }
    }
  }

  const evidence = parseEvidence(target.evidenceJson);
  const unavailable = [
    `Evidencia: ${
      Object.entries(evidence)
        .filter(([, v]): boolean => v === true)
        .map(([k]): string => k)
        .join(", ") || "ninguna"
    }.`,
    "Vulnerabilidades: no disponibles en la BD.",
    `Confianza: ${getTrustLabel(target.analysisPhase)}.`,
  ];
  if (y > 70) {
    y = drawSectionTitle(page, "Alcance de esta ficha", y - 2, bold);
    for (const note of unavailable) {
      y = drawWrapped(page, note, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 7.2, TEXT_MUTED) - 2;
    }
  }
}

export class ScanReportPdfService {
  async generate(data: ScanReportData): Promise<Uint8Array> {
    const doc = await PDFDocument.create();
    doc.setTitle(`Radar scan report - ${data.scan.targetRoot}`);
    doc.setSubject("Observed scan data with explicit evidence and confidence limitations");
    doc.setCreator("Radar API");
    doc.setCreationDate(new Date());

    const regular = await doc.embedFont(StandardFonts.Helvetica);
    const bold = await doc.embedFont(StandardFonts.HelveticaBold);

    drawSummaryPage(doc, data, regular, bold);
    data.targets.forEach((target, index): void => {
      drawTargetPage(doc, target, index, data.targets.length, regular, bold);
    });

    const pages = doc.getPages();
    pages.forEach((page, index): void => {
      page.drawText(`Radar | scan ${data.scan.id} | pagina ${index + 1} de ${pages.length}`, {
        x: MARGIN,
        y: 20,
        font: regular,
        size: 7,
        color: TEXT_MUTED,
      });
    });

    return doc.save();
  }
}
