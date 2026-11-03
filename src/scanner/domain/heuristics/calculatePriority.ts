import type { AnalyzedTarget } from "../../../types";
import { scoreExposure } from "./calculateExposure";
import { scoreImpact } from "./calculateImpact";
import { scoreLifeOfServer } from "./calculateLifeOsServer";
import { scoreWeakness } from "./calculateWeakness";
import { SENSORS } from "../../../const";

/**
 * Clasifica un activo según su riesgo técnico y su disponibilidad observable.
 *
 * @description
 * - QUÉ: Representa la prioridad operativa que el Radar asigna a un host.
 * - CÓMO: Suma vida, exposición, impacto y debilidades, y fuerza prioridad baja para activos inalcanzables.
 * - PARA QUÉ: Ordena la atención del equipo entre hallazgos bajos, medios, altos y críticos.
 */
export function calculatePriority(item: AnalyzedTarget): number {
  // 0. Los muertos no son prioridad
  const isLive = scoreLifeOfServer(item);
  const exposure = scoreExposure(item);
  const impact = scoreImpact(item);
  const weakness = scoreWeakness(item);

  const total = isLive + exposure + impact + weakness;
  // Clasificación final
  if (item.ip === "0.0.0.0" || item.http_intel?.error === "Unreachable")
    return SENSORS.PRIORITY.LOW;
  if (total >= 130) return SENSORS.PRIORITY.CRITICAL; // Bases de datos expuestas
  if (total >= 60) return SENSORS.PRIORITY.HIGH; // Puertos de gestión o keywords sensibles
  if (total >= 20) return SENSORS.PRIORITY.MEDIUM; // Sitios vivos en infra propia
  return SENSORS.PRIORITY.LOW;
}
