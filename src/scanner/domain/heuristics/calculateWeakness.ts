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
export function scoreWeakness(item: AnalyzedTarget): number {
  let score = 0;

  const sec: SecurityHeaders = item.http_intel?.security || {
    hsts: null,
    csp: null,
    xfo: null,
    nosniff: null,
  };

  // Solo penalizamos si el header fue medido explícitamente y es falso (false)
  if (sec.hsts === false) score += 10;
  if (sec.csp === false) score += 8;

  const nosniffMissing = sec.nosniff === false;
  const xfoMissing = sec.xfo === false;
  if (nosniffMissing || xfoMissing) score += 3;

  const fp = fingerprintServer(item.webserver);

  if (fp.version) score += 25;

  if (fp.product && fp.product !== "unknown" && item.cdn === CDN_PROVIDERS.NONE) {
    score += 5;
  }

  if (fp.product === "unknown" && item.webserver) score += 2; // Penalización por "Obscuridad"

  if (item.cdn === CDN_PROVIDERS.NONE) score += 10;
  else if (item.cdn !== null && item.cdn !== undefined) {
    score -= 15;
  }

  return Math.max(0, score);
}
