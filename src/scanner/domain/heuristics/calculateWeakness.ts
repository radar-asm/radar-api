import { CDN_PROVIDERS } from "../../../const";
import type { AnalyzedTarget, Fingerprint, SecurityHeaders } from "../../../types";

export function fingerprintServer(server: string | null): Fingerprint {
  if (!server) return { product: null, server: null, version: null };

  const s = server.toLowerCase();

  // Regex genérico para capturar (letras, números, guiones)
  const genericMatch = s.match(/^([a-z0-9-]+)(?:\/([\d.]+))?/i);

  if (genericMatch) {
    return {
      product: genericMatch[1] || null,
      version: genericMatch[2] || null,
      server: s,
    };
  }

  return { product: "unknown", version: null, server: s };
}

/**
 * Calcula debilidades técnicas y ausencia de controles de protección.
 *
 * @description
 * - QUÉ: Representa la higiene de seguridad observable en headers, banners, versiones y CDN.
 * - CÓMO: Penaliza controles faltantes y versiones expuestas, compensando parcialmente la protección de un CDN.
 * - PARA QUÉ: Completa el riesgo técnico del activo más allá de su impacto y superficie de red.
 */

export interface ScoreWeaknessData {
  score: number;
  securityHeaders: SecurityHeaders;
  fingerprint: Fingerprint;
  cdn: number | null;
  missingHeaders: (keyof SecurityHeaders)[];
}
export interface ScoreWeaknessData {
  score: number;
  securityHeaders: SecurityHeaders;
  fingerprint: Fingerprint;
  cdn: number | null;
  missingHeaders: (keyof SecurityHeaders)[];
}

export function scoreWeakness(
  item: AnalyzedTarget
): ScoreWeaknessData {
  let score = 0;

  const securityHeaders: SecurityHeaders =
    item.http_intel?.security ?? {
      hsts: null,
      csp: null,
      xfo: null,
      nosniff: null,
    };

  const missingHeaders = (
    Object.keys(securityHeaders) as (keyof SecurityHeaders)[]
  ).filter((header) => securityHeaders[header] === false);

  if (securityHeaders.hsts === false) score += 10;
  if (securityHeaders.csp === false) score += 8;

  if (
    securityHeaders.nosniff === false ||
    securityHeaders.xfo === false
  ) {
    score += 3;
  }

  const fingerprint = fingerprintServer(item.webserver);

  if (fingerprint.version) {
    score += 25;
  }

  if (
    fingerprint.product &&
    fingerprint.product !== "unknown" &&
    item.cdn === CDN_PROVIDERS.NONE
  ) {
    score += 5;
  }

  if (fingerprint.product === "unknown" && item.webserver) {
    score += 2;
  }

  const hasCdn =
    item.cdn !== null &&
    item.cdn !== undefined &&
    item.cdn !== CDN_PROVIDERS.NONE;

  // Se conserva la penalización por ausencia de CDN
  // para compatibilidad con el scoring anterior.
  // No se aplica una mitigación global por CDN.
  if (!hasCdn) {
    score += 10;
  }

  const hasAllSecurityHeaders =
    securityHeaders.hsts === true &&
    securityHeaders.csp === true &&
    securityHeaders.nosniff === true &&
    securityHeaders.xfo === true;

  if (hasAllSecurityHeaders) {
    score -= 20;
  }

  return {
    score,
    securityHeaders,
    fingerprint,
    cdn: item.cdn ?? null,
    missingHeaders,
  };
}
