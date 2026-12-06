import { z } from "zod";

export const CveSeveritySchema = z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]);
export const InventorySecurityGapSchema = z.enum(["HSTS", "CSP", "XFO", "NOSNIFF"]);
export const InventoryExposedPortSchema = z.object({
  port: z.number().int().min(1).max(65535),
  service: z.string().nullable(),
  version: z.string().nullable(),
});
export const InventoryAffectedTargetSchema = z.object({
  targetId: z.number().int().positive(),
  scanId: z.number().int().positive(),
  host: z.string().min(1),
  ip: z.string().nullable(),
  statusCode: z.number().int().nullable(),
  webserver: z.string().nullable(),
  analysisConfidence: z.enum(["low", "medium", "high"]),
  ports: z.array(InventoryExposedPortSchema),
  securityGaps: z.array(InventorySecurityGapSchema),
  detectedAt: z.string().nullable(),
});
export const CveInventoryItemSchema = z.object({
  cveId: z.string().min(1),
  severity: CveSeveritySchema,
  score: z.number().min(0).max(10).nullable(),
  description: z.string().nullable(),
  affectedSubdomainsCount: z.number().int().nonnegative(),
  sampleHosts: z.array(z.string().min(1)).max(3),
  detectedTechnologies: z.array(z.string().min(1)),
  firstSeenAt: z.string().nullable(),
  lastSeenAt: z.string().nullable(),
  affectedTargets: z.array(InventoryAffectedTargetSchema).min(1),
});
export const CveInventorySummarySchema = z.object({
  totalUniqueCves: z.number().int().nonnegative(),
  bySeverity: z.object({
    CRITICAL: z.number().int().nonnegative(),
    HIGH: z.number().int().nonnegative(),
    MEDIUM: z.number().int().nonnegative(),
    LOW: z.number().int().nonnegative(),
    UNKNOWN: z.number().int().nonnegative(),
  }),
  topTechnologies: z
    .array(
      z.object({
        technology: z.string().min(1),
        cveCount: z.number().int().nonnegative(),
        affectedSubdomainsCount: z.number().int().nonnegative(),
      }),
    )
    .max(8),
});
export const CveInventoryPaginationSchema = z.object({
  page: z.number().int().positive(),
  pageSize: z.number().int().positive(),
  totalItems: z.number().int().nonnegative(),
  totalPages: z.number().int().nonnegative(),
});
export const CveInventoryResponseSchema = z.object({
  success: z.literal(true),
  organizationId: z.number().int().positive(),
  summary: CveInventorySummarySchema,
  data: z.array(CveInventoryItemSchema),
  pagination: CveInventoryPaginationSchema,
});

export type CveSeverity = z.infer<typeof CveSeveritySchema>;
export type InventorySecurityGap = z.infer<typeof InventorySecurityGapSchema>;
export type InventoryExposedPort = z.infer<typeof InventoryExposedPortSchema>;
export type InventoryAffectedTarget = z.infer<typeof InventoryAffectedTargetSchema>;
export type CveInventoryItem = z.infer<typeof CveInventoryItemSchema>;
export type CveInventorySummary = z.infer<typeof CveInventorySummarySchema>;
export type CveInventoryPagination = z.infer<typeof CveInventoryPaginationSchema>;
export type CveInventoryResponse = z.infer<typeof CveInventoryResponseSchema>;

export type CveInventoryQuery = {
  organizationId: number;
  tenantId: number;
  page: number;
  pageSize: number;
  search: string | null;
  severity: CveSeverity | null;
  technology: string | null;
};
