import type { FinalizationTarget, PostgresScanRepository } from '../src/scanner/repository';

const api = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="
const NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0";

const cveCache = new Map<string, VulnerabilityRecord[]>();

// ─────────────────────────────────────────────────────────────────────────────
// NVD CVE 2.0 API Response Parser
// Filters vulnerabilities that affect a given vendor:product@version and maps
// them to a flat VulnerabilityRecord suitable for database insertion.
// No external dependencies — pure TypeScript.
// ─────────────────────────────────────────────────────────────────────────────

// ── Interfaces: NVD CVE 2.0 response shape ───────────────────────────────────
type SeverityType = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

/** A single CPE match entry inside a configuration node. */
interface CpeMatch {
  vulnerable: boolean;
  /** CPE 2.3 URI, e.g. "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*" */
  criteria: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}

/** A logical node grouping one or more CPE matches. */
interface CveNode {
  operator?: string;
  negate?: boolean;
  cpeMatch: CpeMatch[];
}

/** A configuration block containing one or more nodes. */
export interface Configuration {
  operator?: string;
  negate?: boolean;
  nodes: CveNode[];
}

/** A description entry (may be in multiple languages). */
export interface Description {
  lang: string;
  value: string;
}

/** CVSS v3.1 / v3.0 metric entry. */
export interface CvssMetricV3x {
  type: "Primary" | "Secondary";
  cvssData: {
    baseScore: number;
    baseSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
  };
}

/** CVSS v2 metric entry — note: baseSeverity lives on the metric, not cvssData. */
export interface CvssMetricV2 {
  type: "Primary" | "Secondary";
  /** For V2, severity is on the metric object itself. */
  baseSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
  cvssData: {
    baseScore: number;
  };
}

/** The metrics block of a CVE. */
export interface CveMetrics {
  cvssMetricV31?: CvssMetricV3x[];
  cvssMetricV30?: CvssMetricV3x[];
  cvssMetricV2?: CvssMetricV2[];
}

/** A single CVE object from the NVD response. */
export interface Cve {
  id: string;
  descriptions: Description[];
  configurations?: Configuration[];
  metrics?: CveMetrics;
}

/** Top-level NVD CVE 2.0 API response. */
export interface NvdResponse {
  vulnerabilities: Array<{ cve: Cve }>;
}

// ── Output interface ──────────────────────────────────────────────────────────

/** Flat record written to the database per affected CVE. */
export interface VulnerabilityRecord {
  cve_id: string;       // e.g. "CVE-2013-4352"
  severity: SeverityType;     // "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN"
  score: number | null; // CVSS base score, e.g. 7.5
  description: string;  // English description text
}

// ── Helper: semver-style version comparison ───────────────────────────────────

/**
 * Compares two version strings numerically, segment by segment (split on ".").
 * Returns negative if a < b, 0 if equal, positive if a > b.
 *
 * Examples:
 *   compareVersions("2.4.6", "2.4.10") → negative  (6 < 10)
 *   compareVersions("2.4.6", "2.4.6")  → 0
 *   compareVersions("2.5.0", "2.4.51") → positive
 */
export function compareVersions(a: string, b: string): number {
  const partsA = a.split(".").map(Number);
  const partsB = b.split(".").map(Number);
  const len = Math.max(partsA.length, partsB.length);

  for (let i = 0; i < len; i++) {
    const segA = partsA[i] ?? 0;
    const segB = partsB[i] ?? 0;
    if (segA !== segB) return segA - segB;
  }
  return 0;
}

// ── Helper: extract version from a CPE 2.3 string ────────────────────────────

/**
 * Parses a CPE 2.3 URI and returns the version component (index 5 after
 * splitting on ":").
 *
 * CPE 2.3 format:
 *   cpe:2.3:<type>:<vendor>:<product>:<version>:<update>:...
 *   [0]  [1] [2]    [3]      [4]       [5]      [6]
 *
 * Returns null when the version slot is a wildcard ("*") or "not applicable" ("-").
 */
export function extractCpeVersion(criteria: string): string | null {
  const parts = criteria.split(":");
  // Index 5 is the version field in CPE 2.3
  const version = parts[5];
  if (!version || version === "*" || version === "-") return null;
  return version;
}

function buildKeywordSearch(tech: ParsedBanner): string {
  const productNames: Record<string, string> = {
    "apache:http_server": "Apache",
    "nginx:nginx": "nginx",
    "microsoft:iis": "Microsoft IIS",
    "openssl:openssl": "OpenSSL",
    "php:php": "PHP",
    "lighttpd:lighttpd": "lighttpd",
    "openresty:openresty": "OpenResty",
  };

  const key = `${tech.vendor}:${tech.product}`;
  const productName = productNames[key] ?? tech.vendor;

  return `${productName} ${tech.version}`;
}

// ── Core: check whether a single CPE match covers the target ─────────────────

/**
 * Returns true if the given CpeMatch entry marks the specified
 * vendor:product@targetVersion as vulnerable.
 *
 * Evaluation order:
 *  1. Must be flagged as vulnerable.
 *  2. criteria must contain "vendor:product".
 *  3. If criteria carries an exact version → compare directly.
 *  4. Otherwise evaluate version range fields.
 *  5. If no range fields exist → the entry covers all versions of the product.
 */
export function isCpeAffected(
  cpeMatch: CpeMatch,
  vendor: string,
  product: string,
  targetVersion: string
): boolean {
  // 1. Must be marked vulnerable
  if (cpeMatch.vulnerable !== true) return false;

  // 2. Must reference the correct vendor:product pair
  const productKey = `${vendor}:${product}`;
  if (!cpeMatch.criteria.includes(productKey)) return false;

  // 3. Exact version match
  const exactVersion = extractCpeVersion(cpeMatch.criteria);
  if (exactVersion !== null) {
    return exactVersion === targetVersion;
  }

  // 4. Range checks — collect which bounds are defined
  const {
    versionStartIncluding,
    versionStartExcluding,
    versionEndIncluding,
    versionEndExcluding,
  } = cpeMatch;

  const hasRange =
    versionStartIncluding !== undefined ||
    versionStartExcluding !== undefined ||
    versionEndIncluding !== undefined ||
    versionEndExcluding !== undefined;

  // 5. No range → all versions of this product are affected
  if (!hasRange) return true;

  // Evaluate each bound that is present
  if (
    versionStartIncluding !== undefined &&
    compareVersions(targetVersion, versionStartIncluding) < 0
  ) {
    return false; // targetVersion < start (inclusive) → not affected
  }

  if (
    versionStartExcluding !== undefined &&
    compareVersions(targetVersion, versionStartExcluding) <= 0
  ) {
    return false; // targetVersion <= start (exclusive) → not affected
  }

  if (
    versionEndExcluding !== undefined &&
    compareVersions(targetVersion, versionEndExcluding) >= 0
  ) {
    return false; // targetVersion >= end (exclusive) → not affected
  }

  if (
    versionEndIncluding !== undefined &&
    compareVersions(targetVersion, versionEndIncluding) > 0
  ) {
    return false; // targetVersion > end (inclusive) → not affected
  }

  return true;
}

// ── Core: check whether a CVE affects the target at all ──────────────────────

/**
 * Returns true if ANY cpeMatch across ALL nodes in ALL configurations of the
 * CVE passes isCpeAffected for the given vendor/product/version.
 */
export function isCveAffected(
  cve: Cve,
  vendor: string,
  product: string,
  targetVersion: string
): boolean {
  if (!cve.configurations || cve.configurations.length === 0) return false;

  for (const config of cve.configurations) {
    for (const node of config.nodes) {
      for (const cpeMatch of node.cpeMatch) {
        if (isCpeAffected(cpeMatch, vendor, product, targetVersion)) {
          return true;
        }
      }
    }
  }
  return false;
}

// ── Helper: extract CVSS score and severity ───────────────────────────────────

/**
 * Extracts the most authoritative CVSS score and severity from a CVE's metrics.
 *
 * Preference order: cvssMetricV31 → cvssMetricV30 → cvssMetricV2
 * Within each version, "Primary" type is preferred over "Secondary".
 *
 * Note: For CVSS v2, baseSeverity is on the metric object itself (not cvssData).
 */
export function extractMetrics(
  metrics: CveMetrics | undefined
): { score: number | null; severity: SeverityType } {
  const defaultResult = { score: null as number | null, severity: "UNKNOWN" as SeverityType };
  if (!metrics) return defaultResult;

  // Helper: pick the Primary entry, or fall back to the first available
  function pickEntry<T extends { type: string }>(
    entries: T[] | undefined
  ): T | undefined {
    if (!entries || entries.length === 0) return undefined;
    return entries.find((e) => e.type === "Primary") ?? entries[0];
  }

  // Try CVSS v3.1
  const v31 = pickEntry(metrics.cvssMetricV31);
  if (v31) {
    return {
      score: v31.cvssData.baseScore,
      severity: v31.cvssData.baseSeverity.toUpperCase() as SeverityType,
    };
  }

  // Try CVSS v3.0
  const v30 = pickEntry(metrics.cvssMetricV30);
  if (v30) {
    return {
      score: v30.cvssData.baseScore,
      severity: v30.cvssData.baseSeverity.toUpperCase() as SeverityType,
    };
  }

  // Try CVSS v2 — baseSeverity is on the metric object, not cvssData
  const v2 = pickEntry(metrics.cvssMetricV2);
  if (v2) {
    return {
      score: v2.cvssData.baseScore,
      severity: v2.baseSeverity.toUpperCase() as SeverityType,
    };
  }

  return defaultResult;
}

// ── Main export: parse and filter the NVD response ───────────────────────────

/**
 * Parses an NVD CVE 2.0 API response and returns only the CVEs that actually
 * affect the specified vendor:product at the given targetVersion, mapped to
 * flat VulnerabilityRecord objects ready for database insertion.
 *
 * @param response      - Raw JSON response from the NVD CVE 2.0 API.
 * @param vendor        - Vendor identifier as it appears in CPE strings (e.g. "apache").
 * @param product       - Product identifier as it appears in CPE strings (e.g. "http_server").
 * @param targetVersion - The exact version string to check (e.g. "2.4.6").
 * @returns             Array of VulnerabilityRecord, one per matching CVE.
 */
export function parseNvdResponse(
  response: NvdResponse,
  vendor: string,
  product: string,
  targetVersion: string
): VulnerabilityRecord[] {
  const results: VulnerabilityRecord[] = [];

  for (const { cve } of response.vulnerabilities) {
    // Skip CVEs that don't affect this product/version
    if (!isCveAffected(cve, vendor, product, targetVersion)) continue;

    // Extract English description (fall back to first available)
    const descEntry =
      cve.descriptions.find((d) => d.lang === "en") ?? cve.descriptions[0];
    const description = descEntry?.value ?? "";

    // Extract CVSS score and severity
    const { score, severity } = extractMetrics(cve.metrics);

    results.push({
      cve_id: cve.id,
      severity,
      score,
      description,
    });
  }

  return results;
}

export interface ParsedBanner {
  vendor: string;
  product: string;
  version: string;
}

export function parseWebserverBanner(banner: string | null | undefined): ParsedBanner | ParsedBanner[] {
  if (!banner || typeof banner !== 'string' || banner.trim() === '') {
    return { vendor: "unknown", product: "unknown", version: "0.0.0" };
  }

  const trimmed = banner.trim();
  const cleanedForParsing = trimmed.replace(/\([^)]*\)/g, '');

  const regex = /([a-zA-Z0-9\-_]+)\/([^\s]+)/g;
  const matches: RegExpExecArray[] = [];
  let match: RegExpExecArray | null;

  while ((match = regex.exec(cleanedForParsing)) !== null) {
    matches.push(match);
  }

  if (matches.length > 1) {
    return matches.map(m => {
      // Forzamos que si m[1] o m[2] vienen vacíos, caigan en un string seguro
      const rawProduct = (m[1] ?? "").trim().toLowerCase();
      const rawVersion = (m[2] ?? "").trim();

      const versionMatch = rawVersion.match(/^([\d\.]+[\w\-]*)/);
      const version: string = (versionMatch ? versionMatch[1] : rawVersion) || "0.0.0";

      let vendor = rawProduct;
      let product = rawProduct;

      if (rawProduct.includes('apache') || rawProduct === 'httpd' || rawProduct.includes('apache-coyote')) {
        vendor = "apache";
        product = "http_server";
      } else if (rawProduct.includes('nginx')) {
        vendor = "nginx";
        product = "nginx";
      } else if (rawProduct.includes('iis') || rawProduct.includes('microsoft')) {
        vendor = "microsoft";
        product = "iis";
      } else if (rawProduct.includes('openssl')) {
        vendor = "openssl";
        product = "openssl";
      } else if (rawProduct.includes('php')) {
        vendor = "php";
        product = "php";
      }

      return { vendor, product, version };
    });
  }

  // Comportamiento para banner simple (sin '/' o con un solo componente)
  if (!trimmed.includes('/')) {
    const lower = trimmed.toLowerCase();
    if (lower === 'desconocido') {
      return { vendor: "desconocido", product: "desconocido", version: "0.0.0" };
    }
    if (lower === 'cloudflare') {
      return { vendor: "cloudflare", product: "cloudflare", version: "0.0.0" };
    }
    return { vendor: lower, product: lower, version: "0.0.0" };
  }

  // Caso con un solo componente con '/'
  const parts = trimmed.split('/');
  const rawProduct = (parts[0] ?? "").trim().toLowerCase();
  const rawVersionPart = parts.slice(1).join('/').trim();
  const versionMatch = rawVersionPart.match(/^([\d\.]+)/);
  const version: string = (versionMatch ? versionMatch[1] : (rawVersionPart.split(' ')[0])) || "0.0.0";

  let vendor = "unknown";
  let product = "unknown";

  if (rawProduct.includes('apache') || rawProduct === 'httpd' || rawProduct.includes('apache-coyote')) {
    vendor = "apache";
    product = "http_server";
  } else if (rawProduct.includes('nginx')) {
    vendor = "nginx";
    product = "nginx";
  } else if (rawProduct.includes('iis') || rawProduct.includes('microsoft')) {
    vendor = "microsoft";
    product = "iis";
  } else if (rawProduct.includes('lighttpd')) {
    vendor = "lighttpd";
    product = "lighttpd";
  } else if (rawProduct.includes('openresty')) {
    vendor = "openresty";
    product = "openresty";
  } else {
    vendor = rawProduct;
    product = rawProduct;
  }

  return { vendor, product, version };
}



export function shouldQueryCves(webserverBanner: string | null): boolean {
  if (!webserverBanner) return false;

  const cleaned = webserverBanner.trim().toLowerCase();

  // 1. Descartar desconocidos, vacíos o campos genéricos sin versión
  if (
    cleaned === "" ||
    cleaned.includes("desconocido") ||
    cleaned.includes("unknown") ||
    !cleaned.includes("/") // Si no tiene barra "/", por lo general no especifica versión (ej: "cloudflare", "apache-coyote")
  ) {
    return false;
  }
  const infrastructureBlacklist = [
    "awselb",          // AWS Load Balancer
    "microsoft-httpapi", // Windows HTTP.sys kernel driver
    "cloudfront",      // CloudFront CDN
    "akamai",          // Akamai Edge
  ];

  if (infrastructureBlacklist.some(item => cleaned.includes(item))) {
    return false; // Los ignoramos por completo
  }

  return true;
}


// Función auxiliar para reintentar con delay
async function fetchWithRetry(url: string, retries = 3, delay = 6000): Promise<Response> {
  for (let i = 0; i < retries; i++) {
    const res = await fetch(url, { cache: "no-cache" });

    // Si nos tira 429 (Too Many Requests) o un error de servidor (5xx)
    if (res.status === 429 || res.status >= 500) {
      console.warn(`[NVD API] Advertencia: Recibido status ${res.status}. Reintento ${i + 1} de ${retries} en ${delay}ms...`);
      if (i < retries - 1) {
        await new Promise(resolve => setTimeout(resolve, delay));
        // Duplicamos el delay para el próximo reintento (backoff exponencial casero)
        delay *= 2;
        continue;
      }
    }

    return res;
  }
  throw new Error("[NVD API ERROR] Se agotaron los reintentos por errores de servidor / rate limit.");
}
export default async function cveService(
  webserver: string,
  scanRepository: PostgresScanRepository
): Promise<VulnerabilityRecord[]> {
  const shouldQuery = shouldQueryCves(webserver);

  console.log("[CVE SERVICE] Se consultarán para:", webserver);

  if (!shouldQuery) {
    console.log(
      "[CVE SERVICE] No se consultarán CVEs para el banner:",
      webserver
    );
    return [];
  }

  const parsed = parseWebserverBanner(webserver);

  // L1: caché en memoria
  if (cveCache.has(webserver)) {
    const cachedVulnerabilities = cveCache.get(webserver)!;

    if (cachedVulnerabilities.length > 0) {
      console.log("[CVE SERVICE] Cache hit (RAM) para:", webserver);
      return cachedVulnerabilities;
    }

    // Una caché vacía no debe impedir una nueva consulta.
    cveCache.delete(webserver);
  }

  console.log("[CVE SERVICE] Tecnologías parseadas:", parsed);

  const techs = Array.isArray(parsed) ? parsed : [parsed];

  const validTechs = techs.filter(
    t =>
      t.version !== "0.0.0" &&
      t.version !== "unknown" &&
      t.vendor !== "unknown"
  );

  if (validTechs.length === 0) {
    console.log(
      "[CVE SERVICE] Se descartó el banner por falta de versión válida:",
      webserver
    );
    return [];
  }

  const allVulnerabilities: VulnerabilityRecord[] = [];

  // L2: caché en base de datos
  try {
    const getCveCache = await scanRepository.getCveByServer(webserver);

    if (getCveCache?.vulnerabilities) {
      const parsedVulns = JSON.parse(
        getCveCache.vulnerabilities
      ) as VulnerabilityRecord[];

      if (parsedVulns.length > 0) {
        console.log("[CVE SERVICE] Cache hit (DB) para:", webserver);

        cveCache.set(webserver, parsedVulns);
        return parsedVulns;
      }

      console.log(
        "[CVE SERVICE] Cache DB vacía. Se volverá a consultar NVD:",
        webserver
      );
    }
  } catch (dbError) {
    console.error(
      "[CVE SERVICE DB ERROR] Falló al consultar la caché en DB:",
      dbError
    );
    // Si falla la DB, continuamos con el fetch externo.
  }

  // Consulta NVD por cada tecnología detectada.
  try {
    for (const tech of validTechs) {
      const keywordSearch = buildKeywordSearch(tech);

      const url =
        `${NVD_CVE_API}?keywordSearch=${encodeURIComponent(keywordSearch)}`;

      console.log("[CVE SERVICE] Consultando NVD:", {
        webserver,
        keywordSearch,
        url,
      });

      const res = await fetchWithRetry(url);

      if (!res.ok) {
        console.error(
          "[CVE SERVICE ERROR] Error al consultar NVD:",
          keywordSearch,
          res.status,
          res.statusText
        );

        throw new Error(
          `NVD request failed: ${res.status} ${res.statusText}`
        );
      }

      const response = await res.json() as NvdResponse;

      console.log("[CVE SERVICE] Respuesta NVD:", {
        keywordSearch,
        returnedByNvd: response.vulnerabilities.length,
      });

      const results = parseNvdResponse(
        response,
        tech.vendor,
        tech.product,
        tech.version
      );

      console.log("[CVE SERVICE] Resultados filtrados:", {
        keywordSearch,
        matchedByParser: results.length,
      });

      allVulnerabilities.push(...results);
    }

    // Deduplicación por CVE ID.
    const uniqueVulnerabilities = Array.from(
      new Map(
        allVulnerabilities.map(v => [v.cve_id, v])
      ).values()
    );

    console.log("[CVE SERVICE] Resultado final:", {
      webserver,
      totalVulnerabilities: uniqueVulnerabilities.length,
    });

    // Persistimos y cacheamos únicamente resultados no vacíos.
    if (uniqueVulnerabilities.length > 0) {
      await scanRepository.writeCveCacheByServer(
        webserver,
        uniqueVulnerabilities
      );

      cveCache.set(webserver, uniqueVulnerabilities);
    }

    return uniqueVulnerabilities;
  } catch (error) {
    console.error(
      "[CVE SERVICE ERROR] Error al obtener CVEs para:",
      webserver,
      error
    );

    throw error;
  }
}

const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));


export async function cveServiceIterator(arrayOfWebservers: FinalizationTarget[], scanRepository: PostgresScanRepository): Promise<Map<string, VulnerabilityRecord[]>> {
  const vulnerabilityMap = new Map<string, VulnerabilityRecord[]>();

  for (const item of arrayOfWebservers) {
    if (item.webserver && !vulnerabilityMap.has(item.webserver)) {
      // Verificamos si ya estaba cacheado antes de llamar al servicio
      const wasCached = cveCache.has(item.webserver);
      console.log("[CVE ITERATOR]:", item.webserver, wasCached ? "(cache hit)" : "(fetching)");

      const vulnerabilities = await cveService(item.webserver, scanRepository);
      vulnerabilityMap.set(item.webserver, vulnerabilities);

      // Solo metemos el delay preventivo si realmente fue a la red (no hubo cache hit)
      if (!wasCached) {
        await delay(6000);
      }
    }
  }

  return vulnerabilityMap;
}