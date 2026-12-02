import type { VulnerabilityRecord } from "../../../../helpers/cveService";
import { KEYWORD_REGISTRY, SENSORS } from "../../../const";
import type { AnalyzedTarget } from "../../../types";
import { buildRiskContext } from "./buildRiskContext";

/**
 * Perfil contextual del activo.
 *
 * Las propiedades representan superficies o funciones inferidas
 * a partir de evidencia disponible. No son confirmaciones funcionales.
 */
type RiskContext = ReturnType<typeof buildRiskContext>;
interface AssetProfile {
  hasHttpSurface: boolean;
  hasHttpResponse: boolean;
  hasHttpsSurface: boolean;
  hasWebApplication: boolean;
  hasAdminSurface: boolean;
  hasDataService: boolean;
  hasRemoteAccess: boolean;
  hasDevopsSurface: boolean;
  hasSensitiveBusinessIdentity: boolean;
  hasDatabaseIdentity: boolean;
  hasProductionIdentity: boolean;
}

export interface VulnerabilitySummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}


/**
 * Componentes disponibles para el feedback de riesgo.
 *
 * Las vulnerabilidades se incorporan como señales estructuradas.
 * Su contribución numérica queda pendiente de definir junto con los pesos.
 */
export interface RiskScoreBreakdown {
  network: number;
  impact: number;
  web: number;
  correlation: number;
  vulnerabilities: VulnerabilitySummary;
}
/**
 * Normaliza keywords para evitar diferencias de casing y espacios.
 */
function normalizeKeyword(keyword: string): string {
  return keyword.toLowerCase().trim();
}

function hasAnyKeyword(context: RiskContext, keywords: readonly string[]): boolean {
  const normalizedKeywords = new Set(keywords.map(normalizeKeyword));

  return context.impact.matchedKeywords.some(({ keyword }): boolean =>
    normalizedKeywords.has(normalizeKeyword(keyword)),
  );
}

// Helper para verificar si alguna keyword de una categoría específica fue detectada.

function hasCategory(context: RiskContext, category: string): boolean {
  const matchingKeywords = KEYWORD_REGISTRY.filter((k): boolean =>
    k.categories.includes(category),
  ).map((k): string => k.keyword);

  return hasAnyKeyword(context, matchingKeywords);
}

function resolveAssetProfile(context: RiskContext): AssetProfile {
  const url = context.url?.toLowerCase() ?? "";

  const hasHttpsSurface = url.startsWith("https://");

  const hasHttpResponse = context.availability.responded;

  const hasHttpSurface =
    hasHttpResponse ||
    context.evidence?.http === true ||
    url.startsWith("http://") ||
    hasHttpsSurface;

  const hasWebApplication =
    context.evidence?.whatweb === true ||
    context.httpStack.length > 0 ||
    Boolean(context.title?.trim());

  // Ahora cada perfil consulta directamente las categorías del registro unificado:
  const hasAdminSurface = hasCategory(context, "access") || hasCategory(context, "administration");
  const hasDatabaseIdentity = hasCategory(context, "database") || hasCategory(context, "data");
  const hasSensitiveBusinessIdentity =
    hasCategory(context, "financial") || hasCategory(context, "government");
  const hasProductionIdentity = hasCategory(context, "production");

  return {
    hasHttpSurface,
    hasHttpResponse,
    hasHttpsSurface,
    hasWebApplication,

    hasAdminSurface,

    hasDataService: context.exposure.categories.data.length > 0,

    hasRemoteAccess: context.exposure.categories.remote.length > 0,

    hasDevopsSurface: context.exposure.categories.devops.length > 0,

    hasSensitiveBusinessIdentity,
    hasDatabaseIdentity,
    hasProductionIdentity,
  };
}

/**
 * Clasifica la exposición de red.
 *
 * Los servicios de datos, administración remota y DevOps
 * son superficies diferentes y pueden coexistir.
 */
function classifyNetworkExposure(context: RiskContext, asset: AssetProfile): number {
  let score = 0;

  if (asset.hasDataService) {
    score += 45;
  }

  if (asset.hasRemoteAccess) {
    score += 22;
  }

  if (asset.hasDevopsSurface) {
    score += 15;
  }

  if (context.exposure.categories.internal.length > 0) {
    score += 8;
  }

  const hasClassifiedPorts =
    asset.hasDataService ||
    asset.hasRemoteAccess ||
    asset.hasDevopsSurface ||
    context.exposure.categories.internal.length > 0 ||
    context.exposure.categories.web.length > 0;

  // Puertos abiertos sin una categoría específica.
  if (!hasClassifiedPorts && context.exposure.ports.length > 0) {
    score += 10;
  } else if (context.exposure.categories.unknown.length > 0) {
    score += 3;
  }

  return Math.min(score, 55);
}

/**
 * Clasifica el impacto contextual del activo.
 *
 * La identidad del hostname es un indicador, no una confirmación
 * de la función real del servicio.
 */
function classifyAssetImpact(context: RiskContext, asset: AssetProfile): number {
  let score = 0;

  if (asset.hasAdminSurface) {
    score += 15;
  }

  if (asset.hasSensitiveBusinessIdentity) {
    score += 20;
  }

  if (asset.hasDatabaseIdentity) {
    score += 12;
  }

  if (asset.hasProductionIdentity) {
    score += 5;
  }

  // La infraestructura propia aporta contexto cuando ya existe
  // una superficie de exposición observable.
  if (
    context.impact.isSelfHosted &&
    (asset.hasDataService || asset.hasRemoteAccess || asset.hasDevopsSurface)
  ) {
    score += 3;
  }

  return Math.min(score, 35);
}

/**
 * Clasifica debilidades de la superficie HTTP.
 *
 * No evalúa headers si no existe una superficie HTTP observable.
 * Tampoco considera la ausencia de un header como evidencia
 * cuando su valor es null.
 */
function classifyWebExposure(context: RiskContext, asset: AssetProfile): number {
  if (!asset.hasHttpSurface || !asset.hasHttpResponse) {
    return 0;
  }

  let score = 0;

  const headers = context.weakness.securityHeaders;

  // HSTS tiene sentido cuando el endpoint utiliza HTTPS.
  if (asset.hasHttpsSurface && headers.hsts === false) {
    score += 7;
  }

  // Estos headers son relevantes para aplicaciones web.
  if (asset.hasWebApplication) {
    if (headers.csp === false) {
      score += 6;
    }

    if (headers.xfo === false) {
      score += 3;
    }

    if (headers.nosniff === false) {
      score += 3;
    }
  }

  // La versión expuesta es información tecnológica,
  // no una vulnerabilidad confirmada.
  if (context.weakness.fingerprint.version) {
    score += 3;
  }

  return Math.min(score, 20);
}

/**
 * Evalúa relaciones entre señales independientes.
 *
 * Evita que la temperatura sea solamente una suma lineal.
 */
function classifyCorrelatedRisk(context: RiskContext, asset: AssetProfile): number {
  let score = 0;

  // Servicio de datos expuesto con identidad de base de datos.
  if (asset.hasDataService && asset.hasDatabaseIdentity) {
    score += 10;
  }

  // Servicio de datos asociado a una identidad sensible.
  if (asset.hasDataService && asset.hasSensitiveBusinessIdentity) {
    score += 8;
  }

  // Administración remota asociada a un panel administrativo.
  if (asset.hasRemoteAccess && asset.hasAdminSurface) {
    score += 10;
  }

  // Panel administrativo con debilidades HTTP observadas.
  if (
    asset.hasAdminSurface &&
    asset.hasHttpResponse &&
    context.weakness.missingHeaders.length >= 2
  ) {
    score += 5;
  }

  // Superficie DevOps y administración remota.
  if (asset.hasDevopsSurface && asset.hasRemoteAccess) {
    score += 8;
  }

  return Math.min(score, 25);
}

type VulnerabilitySeverity = VulnerabilityRecord["severity"];

const VULNERABILITY_SEVERITY_ORDER: Record<VulnerabilitySeverity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,
};

export function summarizeVulnerabilities(
  vulnerabilities: readonly VulnerabilityRecord[],
): VulnerabilitySummary {
  const uniqueVulnerabilities = new Map<string, VulnerabilitySeverity>();

  for (const vulnerability of vulnerabilities) {
    const cveId = vulnerability.cve_id.trim().toUpperCase();
    const currentSeverity = uniqueVulnerabilities.get(cveId);

    if (
      currentSeverity === undefined ||
      VULNERABILITY_SEVERITY_ORDER[vulnerability.severity] >
        VULNERABILITY_SEVERITY_ORDER[currentSeverity]
    ) {
      uniqueVulnerabilities.set(cveId, vulnerability.severity);
    }
  }

  const summary: VulnerabilitySummary = {
    total: uniqueVulnerabilities.size,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  };

  for (const severity of uniqueVulnerabilities.values()) {
    switch (severity) {
      case "CRITICAL":
        summary.critical++;
        break;
      case "HIGH":
        summary.high++;
        break;
      case "MEDIUM":
        summary.medium++;
        break;
      case "LOW":
        summary.low++;
        break;
      case "UNKNOWN":
        summary.unknown++;
        break;
    }
  }

  return summary;
}

/**
 * Incorpora las vulnerabilidades al conjunto de señales evaluadas por el
 * scoring. Devuelve el resumen; su peso numérico se definirá posteriormente.
 */
function classifyVulnerabilityRisk(context: RiskContext): VulnerabilitySummary {
  return summarizeVulnerabilities(context.vulnerabilities);
}

/**
 * Construye el desglose completo de señales del activo.
 *
 * Las vulnerabilidades ya forman parte del flujo de evaluación, pero todavía
 * no se suman al total porque la política de pesos está pendiente de definición.
 */
export function calculateRiskBreakdown(context: RiskContext): RiskScoreBreakdown {
  const asset = resolveAssetProfile(context);

  return {
    network: classifyNetworkExposure(context, asset),
    impact: classifyAssetImpact(context, asset),
    web: classifyWebExposure(context, asset),
    correlation: classifyCorrelatedRisk(context, asset),
    vulnerabilities: classifyVulnerabilityRisk(context),
  };
}

/**
 * Orquestador de clasificación contextual.
 *
 * Devuelve una temperatura de 0 a 100. No representa una probabilidad de
 * compromiso. Los componentes numéricos actuales se mantienen sin cambios
 * hasta definir los pesos de Vulnerability Risk.
 */
export function calculateRiskTotal(context: RiskContext): number {
  const breakdown = calculateRiskBreakdown(context);

  console.log("calculate Risk Total", breakdown);

  const total =
    breakdown.network + breakdown.impact + breakdown.web + breakdown.correlation;

  console.log("calculate Risk Total", { total });

  return Math.min(100, Math.max(0, Math.round(total)));
}

export function calculatePriority(item: AnalyzedTarget): number {
  const context = buildRiskContext(item);
  const totalScore = calculateRiskTotal(context);

  // Umbrales limpios basados en una escala porcentual de 0 a 100
  if (totalScore >= 75) return SENSORS.PRIORITY.CRITICAL;
  if (totalScore >= 45) return SENSORS.PRIORITY.HIGH;
  if (totalScore >= 20) return SENSORS.PRIORITY.MEDIUM;
  return SENSORS.PRIORITY.LOW;
}
