import type { AnalyzedTarget } from "../../../types";

/**
 * Calcula la superficie de red expuesta por un activo.
 *
 * @description
 * - QUÉ: Representa el riesgo operativo de puertos públicos y servicios accesibles.
 * - CÓMO: Agrupa puertos por categorías, limita la acumulación por categoría y pondera superficie desconocida o extensa.
 * - PARA QUÉ: Distingue una exposición crítica de una presencia web normal al ordenar hallazgos.
 */

const DataList = [3306, 5432, 27017, 1521, 6379, 11211, 9200, 9300];
const RemoteList = [21, 22, 23, 3389, 5900, 1723];
const InternalList = [135, 137, 138, 139, 445, 389, 636, 2000];
const DevopsList = [2375, 2376, 8080, 5000, 9000, 9100];

export const ACTIONABLE_EXPOSURE_PORTS: readonly number[] = [
  ...DataList,
  ...RemoteList,
  ...InternalList,
  ...DevopsList,
];
export interface ScoreExposureData {
  score: number;
  ports: number[];

  categories: {
    data: number[];
    remote: number[];
    internal: number[];
    devops: number[];
    web: number[];
    unknown: number[];
  };
}

export function scoreExposure(item: AnalyzedTarget): ScoreExposureData {
  let score = 0;

  const ports = [...new Set(item.open_ports?.map((p): number => p.port) ?? [])];

  const categories: ScoreExposureData["categories"] = {
    data: [],
    remote: [],
    internal: [],
    devops: [],
    web: [],
    unknown: [],
  };

  if (ports.length === 0) {
    return { score, ports, categories };
  }

  const categoryDefinitions = [
    { name: "data" as const, list: DataList, base: 40, extra: 10 },
    { name: "remote" as const, list: RemoteList, base: 40, extra: 15 },
    { name: "internal" as const, list: InternalList, base: 30, extra: 10 },
    { name: "devops" as const, list: DevopsList, base: 25, extra: 5 },
  ];

  for (const category of categoryDefinitions) {
    const matches = ports.filter((port): boolean => category.list.includes(port));

    categories[category.name] = matches;

    if (matches.length > 0) {
      score += category.base + (matches.length - 1) * category.extra;
    }
  }

  categories.web = ports.filter((port): boolean => port === 80 || port === 443);

  if (categories.web.length > 0) {
    score += 10;
  }

  const allKnown = [...DataList, ...RemoteList, ...InternalList, ...DevopsList, 80, 443];

  categories.unknown = ports.filter((port): boolean => !allKnown.includes(port));

  score += categories.unknown.length * 2;

  if (ports.length > 10) {
    score += 15;
  } else if (ports.length > 5) {
    score += 5;
  }

  return {
    score,
    ports,
    categories,
  };
}
