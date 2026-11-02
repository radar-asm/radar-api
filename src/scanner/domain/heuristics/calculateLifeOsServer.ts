import { STATUS_WEIGHTS } from "../../../const";
import type { AnalyzedTarget } from "../../../types";

/**
 * Estima si un host está vivo y cuánto valor aporta su respuesta HTTP al riesgo.
 *
 * @description
 * - QUÉ: Representa la evidencia de disponibilidad y exposición observable del servidor.
 * - CÓMO: Normaliza el status, aplica pesos específicos y usa rangos conservadores para códigos no catalogados.
 * - PARA QUÉ: Evita priorizar activos inaccesibles y alimenta la clasificación final de riesgo.
 */
export function scoreLifeOfServer(item: AnalyzedTarget): number {
  const rawStatus = item.http_intel?.status ?? item.status_code;

  if (rawStatus === undefined || rawStatus === null) return 0;

  // Sanitizado estricto a número
  const status = typeof rawStatus === "number" ? rawStatus : parseInt(String(rawStatus), 10);

  if (isNaN(status) || status <= 0) return 0;
  const weight = STATUS_WEIGHTS[status];

  if (weight !== undefined) {
    return weight;
  }

  // Fallback por rangos estándar
  if (status >= 200 && status < 300) return 5; // Otros 2xx no listados
  if (status >= 300 && status < 400) return 4; // Otras redirecciones
  if (status >= 400 && status < 500) return 2; // Otros 4xx
  if (status >= 500 && status < 600) return 1; // Otros 5xx (servidor vivo pero inestable)

  return 0;
}
