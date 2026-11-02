import { criticalKeywords, SENSORS } from "../../../const";
import type { AnalyzedTarget } from "../../../types";

/**
 * Calcula el impacto de negocio asociado al activo analizado.
 *
 * @description
 * - QUÉ: Representa la sensibilidad funcional y estratégica del host.
 * - CÓMO: Acumula keywords por tiers sin doble contabilizar coincidencias, y suma infraestructura propia y señales PHP.
 * - PARA QUÉ: Eleva la prioridad de activos administrativos, críticos o con tecnología de alto interés.
 */
export function scoreImpact(item: AnalyzedTarget): number {
  let score = 0;
  let host = item.host.toLowerCase();

  // 1. Clonamos los arrays y los ordenamos por longitud de mayor a menor.
  // Esto garantiza que "gitlab" se evalúe ANTES que "git", y "dbadmin" ANTES que "admin".
  const tier1Sorted = [...criticalKeywords.tier1].sort((a, b): number => b.length - a.length);
  const tier2Sorted = [...criticalKeywords.tier2].sort((a, b): number => b.length - a.length);
  const tier3Sorted = [...criticalKeywords.tier3].sort((a, b): number => b.length - a.length);

  // Procesar Tier 1 (50 pts)
  tier1Sorted.forEach((k): void => {
    if (host.includes(k)) {
      score += 50;
      host = host.replace(k, "___");
    }
  });

  // Procesar Tier 2 (30 pts)
  tier2Sorted.forEach((k): void => {
    if (host.includes(k)) {
      score += 30;
      host = host.replace(k, "___");
    }
  });

  // Procesar Tier 3 (10 pts)
  tier3Sorted.forEach((k): void => {
    if (host.includes(k)) {
      score += 10;
      host = host.replace(k, "___");
    }
  });

  // Bonificación por infraestructura propia
  if (item.infra_type === SENSORS.INFRA_TYPE.SELF_HOSTED) {
    score += 20;
  }

  // Bonus por stack PHP
  const isPhp = item.http_stack?.some(
    (s): boolean =>
      s.name.toLowerCase().includes("php") || (s.name === "Cookies" && s.version === "PHPSESSID"),
  );
  if (isPhp) score += 15;

  return score;
}
