export interface InfrastructureFilters {
  isCloud?: boolean;
  isProxy?: boolean;
  countries?: string[];
}

export interface DeltaFilters {
  ports?: number[];
  webservers?: string[];
  has_security_flaws?: boolean;
  missing_headers?: ("hsts" | "csp" | "xfo" | "nosniff")[];
  infrastructure?: InfrastructureFilters;
  app_status?: number[];
}

export interface CustomDeltaRequest {
  currentScanId: number;
  previousScanId: number;
  filters?: DeltaFilters;
}

const ALLOWED_ROOT_KEYS = new Set(["currentScanId", "previousScanId", "filters"]);
const ALLOWED_FILTER_KEYS = new Set([
  "ports",
  "webservers",
  "has_security_flaws",
  "missing_headers",
  "infrastructure",
  "app_status",
]);

export function validateDeltaPayload(payload: any): string | null {
  if (!payload || typeof payload !== "object") return "Payload inválido.";

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_ROOT_KEYS.has(key)) return `Parámetro raíz no permitido: '${key}'`;
  }

  if (payload.filters) {
    for (const key of Object.keys(payload.filters)) {
      if (!ALLOWED_FILTER_KEYS.has(key)) return `Filtro no reconocido: 'filters.${key}'`;
    }
  }
  return null;
}
