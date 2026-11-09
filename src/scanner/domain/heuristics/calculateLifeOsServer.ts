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

export interface ScoreLifeOfServerData {
  score: number;
  status: number | null;
  responded: boolean;
}

export function scoreLifeOfServer(
  item: AnalyzedTarget
): ScoreLifeOfServerData {
  const rawStatus =
    item.http_intel?.status ?? item.status_code;

  if (rawStatus === undefined || rawStatus === null) {
    return {
      score: 0,
      status: null,
      responded: false,
    };
  }

  const status =
    typeof rawStatus === "number"
      ? rawStatus
      : Number.parseInt(String(rawStatus), 10);

  if (!Number.isInteger(status) || status <= 0 || status > 599) {
    return {
      score: 0,
      status: null,
      responded: false,
    };
  }

  const weight = STATUS_WEIGHTS[status];

  if (weight !== undefined) {
    return {
      score: weight,
      status,
      responded: true,
    };
  }

  if (status >= 200 && status < 300) {
    return { score: 5, status, responded: true };
  }

  if (status >= 300 && status < 400) {
    return { score: 4, status, responded: true };
  }

  if (status >= 400 && status < 500) {
    return { score: 2, status, responded: true };
  }

  if (status >= 500 && status < 600) {
    return { score: 1, status, responded: true };
  }

  return {
    score: 0,
    status,
    responded: false,
  };
}
