import type { AnalysisConfidence, GrantedRole } from "../types";

export type CveSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export type InventoryExposedPort = {
  port: number;
  service: string | null;
  version: string | null;
};

export type InventorySecurityGap = "HSTS" | "CSP" | "XFO" | "NOSNIFF";

export type InventoryAffectedTarget = {
  targetId: number;
  scanId: number;
  host: string;
  ip: string | null;
  statusCode: number | null;
  webserver: string | null;
  analysisConfidence: AnalysisConfidence;
  ports: InventoryExposedPort[];
  securityGaps: InventorySecurityGap[];
  detectedAt: string | null;
};

export type CveInventoryItem = {
  cveId: string;
  severity: CveSeverity;
  score: number | null;
  description: string | null;
  affectedSubdomainsCount: number;
  sampleHosts: string[];
  detectedTechnologies: string[];
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  affectedTargets: InventoryAffectedTarget[];
};

export type CveInventorySummary = {
  totalUniqueCves: number;
  bySeverity: Record<CveSeverity, number>;
  topTechnologies: Array<{
    technology: string;
    cveCount: number;
    affectedSubdomainsCount: number;
  }>;
};

export type CveInventoryPagination = {
  page: number;
  pageSize: number;
  totalItems: number;
  totalPages: number;
};

export type CveInventoryResponse = {
  success: true;
  organizationId: number;
  summary: CveInventorySummary;
  data: CveInventoryItem[];
  pagination: CveInventoryPagination;
};

export type CveInventoryQuery = {
  organizationId: number;
  tenantId: number;
  page: number;
  pageSize: number;
  search: string | null;
  severity: CveSeverity | null;
  technology: string | null;
};

export type CveInventoryAccess = {
  organizationId: number;
  tenantId: number;
  userId: number;
  role: GrantedRole;
};
