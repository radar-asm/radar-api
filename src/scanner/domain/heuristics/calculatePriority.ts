import type { AnalyzedTarget } from "../../../types";
import { SENSORS } from "../../../const";
import { buildRiskContext } from './buildRiskContext';

type RiskContext = ReturnType<typeof buildRiskContext>;


/**
 * Perfil contextual del activo.
 *
 * Las propiedades representan superficies o funciones inferidas
 * a partir de evidencia disponible. No son confirmaciones funcionales.
 */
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

/**
 * Normaliza keywords para evitar diferencias de casing y espacios.
 */
function normalizeKeyword(keyword: string): string {
  return keyword.toLowerCase().trim();
}

function hasAnyKeyword(
  context: RiskContext,
  keywords: readonly string[]
): boolean {
  const normalizedKeywords = new Set(
    keywords.map(normalizeKeyword)
  );

  return context.impact.matchedKeywords.some(({ keyword }) =>
    normalizedKeywords.has(normalizeKeyword(keyword))
  );
}

/**
 * Identifica las superficies que realmente podemos evaluar.
 *
 * No utiliza los tiers como escala absoluta de criticidad:
 * las keywords se interpretan por su significado funcional.
 */
function resolveAssetProfile(
  context: RiskContext
): AssetProfile {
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

  const hasAdminSurface = hasAnyKeyword(context, [
    "admin",
    "root",
    "cpanel",
    "plesk",
    "panel",
  ]);

  const hasDatabaseIdentity = hasAnyKeyword(context, [
    "db",
    "database",
    "redis",
    "mysql",
    "postgres",
    "mongodb",
    "mongo",
    "storage",
    "s3",
  ]);

  const hasSensitiveBusinessIdentity = hasAnyKeyword(context, [
    "bank",
    "payment",
    "crypto",
  ]);

  const hasProductionIdentity = hasAnyKeyword(context, [
    "prod",
    "production",
  ]);

  return {
    hasHttpSurface,
    hasHttpResponse,
    hasHttpsSurface,
    hasWebApplication,

    hasAdminSurface,

    hasDataService:
      context.exposure.categories.data.length > 0,

    hasRemoteAccess:
      context.exposure.categories.remote.length > 0,

    hasDevopsSurface:
      context.exposure.categories.devops.length > 0,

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
function classifyNetworkExposure(
  context: RiskContext,
  asset: AssetProfile
): number {
  let score = 0;

  if (asset.hasDataService) {
    score += 40;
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
    context.exposure.categories.internal.length > 0;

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
function classifyAssetImpact(
  context: RiskContext,
  asset: AssetProfile
): number {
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
    (
      asset.hasDataService ||
      asset.hasRemoteAccess ||
      asset.hasDevopsSurface
    )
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
function classifyWebExposure(
  context: RiskContext,
  asset: AssetProfile
): number {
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
function classifyCorrelatedRisk(
  context: RiskContext,
  asset: AssetProfile
): number {
  let score = 0;

  // Servicio de datos expuesto con identidad de base de datos.
  if (
    asset.hasDataService &&
    asset.hasDatabaseIdentity
  ) {
    score += 10;
  }

  // Servicio de datos asociado a una identidad sensible.
  if (
    asset.hasDataService &&
    asset.hasSensitiveBusinessIdentity
  ) {
    score += 8;
  }

  // Administración remota asociada a un panel administrativo.
  if (
    asset.hasRemoteAccess &&
    asset.hasAdminSurface
  ) {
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
  if (
    asset.hasDevopsSurface &&
    asset.hasRemoteAccess
  ) {
    score += 5;
  }

  return Math.min(score, 25);
}

/**
 * Orquestador de clasificación contextual.
 *
 * Recibe el RiskContext y devuelve una temperatura de 0 a 100.
 * No representa una probabilidad de compromiso.
 *
 * Vulnerability Intelligence queda fuera de este clasificador.
 */
function calculateRiskTotal(context: RiskContext): number {
  const asset = resolveAssetProfile(context);

  const networkScore = classifyNetworkExposure(context, asset);
  const impactScore = classifyAssetImpact(context, asset);
  const webScore = classifyWebExposure(context, asset);
  const correlationScore = classifyCorrelatedRisk(context, asset);

  const total =
    networkScore +
    impactScore +
    webScore +
    correlationScore;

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