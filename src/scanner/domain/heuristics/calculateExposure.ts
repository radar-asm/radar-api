import type { AnalyzedTarget } from "../../../types";

/**
 * Calcula la superficie de red expuesta por un activo.
 *
 * @description
 * - QUÉ: Representa el riesgo operativo de puertos públicos y servicios accesibles.
 * - CÓMO: Agrupa puertos por categorías, limita la acumulación por categoría y pondera superficie desconocida o extensa.
 * - PARA QUÉ: Distingue una exposición crítica de una presencia web normal al ordenar hallazgos.
 */
export function scoreExposure(item: AnalyzedTarget): number {
  let score = 0;
  const ports = item.open_ports?.map((p): number => p.port) || [];
  if (ports.length === 0) return 0;

  const categories = [
    { name: "data", list: [3306, 5432, 27017, 1521, 6379, 11211, 9200, 9300], base: 40, extra: 10 },
    { name: "remote", list: [21, 22, 23, 3389, 5900, 1723], base: 40, extra: 15 },
    { name: "internal", list: [135, 137, 138, 139, 445, 389, 636, 2000], base: 30, extra: 10 },
    { name: "devops", list: [2375, 2376, 8080, 5000, 9000, 9100], base: 25, extra: 5 },
  ];

  // 1. Procesar Categorías (Con acumulación limitada)
  categories.forEach((cat): void => {
    const matches = ports.filter((p): boolean => cat.list.includes(p));
    if (matches.length > 0) {
      // El primero suma el "base" (ej. 40), los demás suman el "extra"
      score += cat.base + (matches.length - 1) * cat.extra;
    }
  });

  //(No acumulativo, es binario: o está o no está)
  if (ports.includes(80) || ports.includes(443)) score += 10;

  // Sumar por puertos desconocidos (Puntaje por 'ruido')
  const allKnown = categories.flatMap((c): number[] => c.list).concat([80, 443]);
  const unknownPorts = ports.filter((p): boolean => !allKnown.includes(p));
  score += unknownPorts.length * 2; // Cada puerto raro suma un poquito

  // 4. Multiplicador de superficie
  if (ports.length > 10) score += 15;
  else if (ports.length > 5) score += 5;

  return score;
}
