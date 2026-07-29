import { STATUS_WEIGHTS } from "../../const";
import type { AnalyzedTarget } from "../../types";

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
