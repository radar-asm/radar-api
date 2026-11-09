import { criticalKeywords, SENSORS } from "../../../const";
import type { AnalyzedTarget, Technology } from "../../../types";

/**
 * Calcula el impacto de negocio asociado al activo analizado.
 *
 * @description
 * - QUÉ: Representa la sensibilidad funcional y estratégica del host.
 * - CÓMO: Acumula keywords por tiers sin doble contabilizar coincidencias, y suma infraestructura propia y señales PHP.
 * - PARA QUÉ: Eleva la prioridad de activos administrativos, críticos o con tecnología de alto interés.
 */
export interface ScoreImpactData {
  score: number;
  host: string;
  matchedKeywords: {
    keyword: string;
    tier: 1 | 2 | 3;
    weight: number;
  }[];
  isSelfHosted: boolean;
  hasPhpStack: boolean;
}

function matchesKeyword(host: string, keyword: string): boolean {
  if (keyword === "pos") {
    const regex = /(?:^|[.-])pos(?:[.-]|$)/i;
    return regex.test(host);
  }
  return host.includes(keyword);
}
export function scoreImpact(item: AnalyzedTarget): ScoreImpactData {
  let score = 0;

  const originalHost = item.host.toLowerCase();
  let hostToAnalyze = originalHost;

  const matchedKeywords: ScoreImpactData["matchedKeywords"] = [];

  const tiers = [
    { keywords: criticalKeywords.tier1, tier: 1 as const, weight: 50 },
    { keywords: criticalKeywords.tier2, tier: 2 as const, weight: 30 },
    { keywords: criticalKeywords.tier3, tier: 3 as const, weight: 10 },
  ];

  for (const tier of tiers) {
    const sorted = [...tier.keywords].sort((a, b): number => b.length - a.length);

    for (const keyword of sorted) {
      if (matchesKeyword(hostToAnalyze, keyword)) {
        score += tier.weight;

        matchedKeywords.push({
          keyword,
          tier: tier.tier,
          weight: tier.weight,
        });

        hostToAnalyze = hostToAnalyze.replace(keyword, "___");
      }
    }
  }

  const isSelfHosted = item.infra_type === SENSORS.INFRA_TYPE.SELF_HOSTED;

  if (isSelfHosted) score += 20;

  const hasPhpStack =
    item.http_stack?.some(
      (s): boolean =>
        s.name.toLowerCase().includes("php") || (s.name === "Cookies" && s.version === "PHPSESSID"),
    ) ?? false;

  if (hasPhpStack) score += 15;

  return {
    score,
    host: originalHost,
    matchedKeywords,
    isSelfHosted,
    hasPhpStack,
  };
}
