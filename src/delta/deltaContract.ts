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
  previousScanId?: number;
  filters?: DeltaFilters;
}

export function validateDeltaPayload(payload: unknown): payload is CustomDeltaRequest {
  return (
    payload !== null &&
    typeof payload === "object" &&
    "currentScanId" in payload &&
    (typeof payload.currentScanId === "number" || typeof payload.currentScanId === "string")
  );
}
