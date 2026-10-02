import { PDFDocument, StandardFonts, rgb, type PDFFont, type PDFPage } from "pdf-lib";
import type { ScanReportData } from "../repository";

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
const DARK = rgb(0.12, 0.18, 0.22);
const MUTED = rgb(0.37, 0.43, 0.46);
const TEAL = rgb(0.03, 0.48, 0.48);
const LIGHT = rgb(0.91, 0.95, 0.94);
const LINE = rgb(0.82, 0.87, 0.86);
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
  while (fitted && font.widthOfTextAtSize(fitted, size) > width)
    fitted = `${fitted.slice(0, -2)}...`;
  return fitted;
}

function drawText(
  page: PDFPage,
  text: string,
  x: number,
  y: number,
  font: PDFFont,
  size: number,
  color = DARK,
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
  drawText(page, title.toUpperCase(), MARGIN, y, font, 9, TEAL);
  drawRule(page, y - 7);
  return y - 24;
}

function drawKeyValue(
  page: PDFPage,
  label: string,
  value: string,
  y: number,
  regular: PDFFont,
  bold: PDFFont,
): number {
  drawText(page, label, MARGIN, y, bold, 8, MUTED);
  drawText(page, value || "No disponible en este scan", MARGIN + 112, y, regular, 9);
  return y - 16;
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
  page.drawText(title, { x, y, font: bold, size: 10, color: DARK });
  let cursor = y - 21;
  const labelWidth = 94;
  const barWidth = width - labelWidth - 34;
  const maxValue = Math.max(1, ...entries.map((entry): number => entry.value));

  for (const entry of entries) {
    page.drawText(fitText(entry.label, regular, 8, labelWidth - 5), {
      x,
      y: cursor + 2,
      font: regular,
      size: 8,
      color: MUTED,
    });
    page.drawRectangle({ x: x + labelWidth, y: cursor, width: barWidth, height: 10, color: LIGHT });
    if (entry.value > 0) {
      page.drawRectangle({
        x: x + labelWidth,
        y: cursor,
        width: Math.max(2, (entry.value / maxValue) * barWidth),
        height: 10,
        color: entry.color || TEAL,
      });
    }
    page.drawText(String(entry.value), {
      x: x + labelWidth + barWidth + 7,
      y: cursor + 1,
      font: bold,
      size: 8,
      color: DARK,
    });
    cursor -= 17;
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
  page.drawRectangle({ x: 0, y: PAGE_HEIGHT - 150, width: PAGE_WIDTH, height: 150, color: DARK });
  page.drawText("RADAR | INFORME DE SUPERFICIE", {
    x: MARGIN,
    y: PAGE_HEIGHT - 55,
    font: bold,
    size: 10,
    color: rgb(0.52, 0.84, 0.79),
  });
  page.drawText(fitText(data.scan.targetRoot, bold, 25, PAGE_WIDTH - 2 * MARGIN), {
    x: MARGIN,
    y: PAGE_HEIGHT - 91,
    font: bold,
    size: 25,
    color: WHITE,
  });
  page.drawText(`Scan #${data.scan.id}  |  ${clean(data.scan.status).toUpperCase()}`, {
    x: MARGIN,
    y: PAGE_HEIGHT - 119,
    font: regular,
    size: 10,
    color: WHITE,
  });

  let y = PAGE_HEIGHT - 180;
  const scanMode =
    data.scan.totalHosts === 0
      ? "No determinable: no hay hosts"
      : data.scan.phase3Hosts === 0
        ? "Fase 2 solamente (modo inferido)"
        : data.scan.phase3Hosts === data.scan.totalHosts
          ? "Fase 3/deep en todos los hosts (modo inferido)"
          : "Mixto: algunos hosts llegaron a fase 3/deep";
  drawKeyValue(page, "Creado", data.scan.createdAt, y, regular, bold);
  y = drawKeyValue(page, "Alcance inferido", scanMode, y - 4, regular, bold);
  y = drawKeyValue(
    page,
    "Confianza del analisis",
    "Fase 2: baja; fase 3/deep: media",
    y - 4,
    regular,
    bold,
  );
  y -= 7;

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
    page.drawRectangle({ x, y: y - 47, width: kpiWidth, height: 47, color: LIGHT });
    page.drawText(String(item.value), { x: x + 10, y: y - 22, font: bold, size: 17, color: DARK });
    page.drawText(item.label, { x: x + 10, y: y - 37, font: regular, size: 7, color: MUTED });
  }
  y -= 72;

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
    .slice(0, 5)
    .map(([port, count]): { label: string; value: number } => ({
      label: `Port ${port}`,
      value: count,
    }));
  if (topPorts.length === 0) topPorts.push({ label: "Sin puertos guardados", value: 0 });

  y = drawBarChart(page, "Estado de los hosts", statuses, MARGIN, y, 248, bold, regular);
  drawBarChart(
    page,
    "Puertos mas frecuentes",
    topPorts,
    MARGIN + 270,
    y + 17 * (statuses.length - topPorts.length),
    240,
    bold,
    regular,
  );
  y -= 9;

  y = drawSectionTitle(page, "Lectura y limites de evidencia", y, bold);
  const notes = [
    "OBSERVADO: estados HTTP, puertos, tecnologias, indicadores de presencia de headers y los intentos HTTP realmente persistidos.",
    "DERIVADO: el nivel de confianza se infiere por fase; fase 2 = baja y fase 3/deep = media. La fase indica alcance intentado, no exito ni una garantia de seguridad.",
    "WHOIS: corresponde al dominio raiz registrado en el scan; no implica WHOIS independiente para cada subdominio.",
    "NO DISPONIBLE: no se persisten vulnerabilidades ni los valores originales de todos los headers HTTP. La ausencia de datos no significa ausencia de vulnerabilidades.",
  ];
  for (const note of notes) {
    page.drawText("-", { x: MARGIN, y, font: bold, size: 8, color: TEAL });
    y = drawWrapped(page, note, MARGIN + 12, y, PAGE_WIDTH - 2 * MARGIN - 12, regular, 8.5) - 7;
  }

  y = drawSectionTitle(page, `Cambios registrados (${data.totalChanges})`, y - 2, bold);
  const changes = data.changes.slice(0, 5);
  if (changes.length === 0) {
    drawText(page, "No hay cambios persistidos para este scan.", MARGIN, y, regular, 8.5, MUTED);
  } else {
    for (const change of changes) {
      const description = `${change.createdAt} | ${change.host} | tipo ${change.changeType ?? "no disponible"} | ${change.fieldChanged || "campo no indicado"}: ${change.oldValue || "(vacio)"} -> ${change.newValue || "(vacio)"}`;
      drawText(page, description, MARGIN, y, regular, 7.5, DARK);
      y -= 13;
    }
    if (data.totalChanges > changes.length) {
      drawText(
        page,
        `Se muestran ${changes.length} de ${data.totalChanges} registros; el detalle completo esta limitado en esta version.`,
        MARGIN,
        y,
        regular,
        7,
        MUTED,
      );
    }
  }
}

function drawWrapped(
  page: PDFPage,
  text: string,
  x: number,
  y: number,
  width: number,
  font: PDFFont,
  size: number,
): number {
  const words = clean(text).split(" ");
  let line = "";
  let cursor = y;
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (font.widthOfTextAtSize(candidate, size) > width && line) {
      page.drawText(line, { x, y: cursor, font, size, color: DARK });
      cursor -= size + 3;
      line = word;
    } else {
      line = candidate;
    }
  }
  if (line) {
    page.drawText(line, { x, y: cursor, font, size, color: DARK });
    cursor -= size + 3;
  }
  return cursor;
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
  page.drawRectangle({ x: 0, y: PAGE_HEIGHT - 93, width: PAGE_WIDTH, height: 93, color: DARK });
  page.drawText(`HOST ${index + 1} DE ${total}`, {
    x: MARGIN,
    y: PAGE_HEIGHT - 31,
    font: bold,
    size: 8,
    color: rgb(0.52, 0.84, 0.79),
  });
  page.drawText(fitText(target.host, bold, 19, PAGE_WIDTH - 2 * MARGIN), {
    x: MARGIN,
    y: PAGE_HEIGHT - 61,
    font: bold,
    size: 19,
    color: WHITE,
  });
  page.drawText(
    `Estado ${target.scanStatus || "no disponible"}  |  confianza ${getTrustLabel(target.analysisPhase)}`,
    {
      x: MARGIN,
      y: PAGE_HEIGHT - 80,
      font: regular,
      size: 8,
      color: WHITE,
    },
  );

  let y = PAGE_HEIGHT - 117;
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
    target.cdn ? "Detectado (indicador)" : "No detectado / no disponible",
    y,
    regular,
    bold,
  );
  y -= 3;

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
    color: DARK,
  });
  y -= 20;
  y =
    drawWrapped(
      page,
      "Se informa presencia/ausencia segun los indicadores guardados; el valor HTTP original del header no esta disponible en este registro.",
      MARGIN,
      y,
      PAGE_WIDTH - 2 * MARGIN,
      regular,
      7.5,
    ) - 7;

  y = drawSectionTitle(page, "Puertos y tecnologias observados", y, bold);
  const ports = parsePorts(target);
  const stack = parseStack(target);
  const portsText = ports.length
    ? ports
        .map(
          (port): string =>
            `${port.port}/${port.service || "servicio desconocido"}${port.version ? ` ${port.version}` : ""}`,
        )
        .join("; ")
    : "No hay puertos guardados; no implica que el host no tenga puertos expuestos.";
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
      `Name servers del dominio raiz: ${nameServers.join(", ") || "No disponibles"}`,
      MARGIN,
      y,
      PAGE_WIDTH - 2 * MARGIN,
      regular,
      8,
    ) - 8;
  y -= 3;

  y = drawSectionTitle(page, "Intentos HTTP persistidos", y, bold);
  const attempts = parseAttempts(target);
  if (attempts.length === 0) {
    y =
      drawWrapped(
        page,
        "No hay intentos HTTP reales persistidos para este host en este scan. No se muestran valores sinteticos.",
        MARGIN,
        y,
        PAGE_WIDTH - 2 * MARGIN,
        regular,
        8,
      ) - 4;
  } else {
    for (const attempt of attempts) {
      const status =
        attempt.statusCode === null ? "sin respuesta HTTP" : `HTTP ${attempt.statusCode}`;
      const size =
        attempt.sizeBytes === null
          ? "tamano no disponible"
          : `${attempt.sizeBytes} bytes${attempt.sizeComplete === 0 ? " (medicion incompleta)" : ""}`;
      const line = `#${attempt.ordinal} ${attempt.kind} | ${attempt.method} | ${status} | ${size} | ${attempt.attemptedAt}`;
      page.drawText(fitText(line, bold, 7.2, PAGE_WIDTH - 2 * MARGIN), {
        x: MARGIN,
        y,
        font: bold,
        size: 7.2,
        color: DARK,
      });
      y -= 12;
      if (attempt.requestHeader) {
        y =
          drawWrapped(
            page,
            `Header probado: ${attempt.requestHeader}`,
            MARGIN + 10,
            y,
            PAGE_WIDTH - 2 * MARGIN - 10,
            regular,
            7,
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
          ) - 2;
      }
    }
  }

  const evidence = parseEvidence(target.evidenceJson);
  const unavailable = [
    `Evidencia declarada por el scan: ${
      Object.entries(evidence)
        .filter(([, value]): boolean => value === true)
        .map(([key]): string => key)
        .join(", ") || "no disponible"
    }.`,
    "Vulnerabilidades: no disponibles en el esquema persistido; esto no significa que no existan.",
    `Confianza asignada por fase: ${getTrustLabel(target.analysisPhase)}. Es una guia de cobertura, no una validacion de exactitud.`,
  ];
  if (y > 82) {
    y = drawSectionTitle(page, "Alcance de esta ficha", y - 2, bold);
    for (const note of unavailable)
      y = drawWrapped(page, note, MARGIN, y, PAGE_WIDTH - 2 * MARGIN, regular, 7.2) - 2;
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
        y: 22,
        font: regular,
        size: 7,
        color: MUTED,
      });
    });

    return doc.save();
  }
}
